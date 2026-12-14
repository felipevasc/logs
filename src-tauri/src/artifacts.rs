//! Bounded, read-only evidence readers. No external commands or file activation.
//! Each observation keeps an offset and an identity anchored to the original.
use crate::{model::Event, operations};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const LIMIT: usize = 64 * 1024 * 1024;
/// Records per artifact. Beyond it the last record carries `log.read.truncated`.
#[cfg(not(test))]
const MAX_RECORDS: usize = 500_000;
#[cfg(test)]
const MAX_RECORDS: usize = 3;
/// Inventory-only files above this size get a sampled identity, not a full hash.
#[cfg(not(test))]
const FULL_HASH_LIMIT: u64 = 1 << 30;
#[cfg(test)]
const FULL_HASH_LIMIT: u64 = 64 * 1024;
#[cfg(not(test))]
const SAMPLE: usize = 4 * 1024 * 1024;
#[cfg(test)]
const SAMPLE: usize = 4096;
const BAD: &str = "Estrutura truncada ou inválida";
/// Internal sentinel: the record budget was reached, keep what was read.
const STOP: &str = "\u{0}artifact-record-limit";
type Emit<'a> = dyn FnMut(Event) -> Result<(), String> + 'a;
type ResultRead = Result<(), String>;

pub fn supported(ext: &str) -> bool {
    matches!(
        ext,
        "pf" | "wer" | "usn" | "pcap" | "pcapng" | "ad1" | "e01" | "dmp" | "etl" | "mft"
    )
}

fn u16le(b: &[u8], p: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(
        b.get(p..p + 2).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
    ))
}
fn u32le(b: &[u8], p: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        b.get(p..p + 4).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
    ))
}
fn u64le(b: &[u8], p: usize) -> Result<u64, String> {
    Ok(u64::from_le_bytes(
        b.get(p..p + 8).ok_or(BAD)?.try_into().map_err(|_| BAD)?,
    ))
}
fn filetime(t: u64) -> Option<i64> {
    if t == 0 {
        return None;
    }
    let millis = (t / 10_000) as i64 - 11_644_473_600_000;
    (0..253_402_300_800_000).contains(&millis).then_some(millis)
}
fn wide(b: &[u8]) -> String {
    let words = b
        .chunks_exact(2)
        .map(|v| u16::from_le_bytes([v[0], v[1]]))
        .take_while(|w| *w != 0);
    char::decode_utf16(words)
        .map(|v| v.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}
fn event(
    source: &str,
    code: &str,
    msg: String,
    t: Option<i64>,
    offset: usize,
    fields: Value,
) -> Event {
    let mut e = Event::empty();
    e.source = source.into();
    e.code = code.into();
    e.message = msg;
    e.timestamp = t;
    e.fields = fields.as_object().cloned().unwrap_or_default();
    e.fields.insert("artifact.offset".into(), json!(offset));
    e
}

pub fn read(path: &Path, label: &str, ext: &str, emit: &mut Emit<'_>) -> ResultRead {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let structured = matches!(ext, "pf" | "usn" | "wer" | "pcap");
    let limit = match ext {
        "wer" => 2 * 1024 * 1024,
        "pf" => 16 * 1024 * 1024,
        _ => LIMIT,
    };
    let parse = structured && size > 0 && size <= limit as u64;
    // A full hash of a multi-gigabyte image would stall the import; a sample
    // of both ends plus the size still identifies the copy, and says so.
    let full = parse || size <= FULL_HASH_LIMIT;
    let (data, hash) = if full {
        whole(&mut file, size, parse)?
    } else {
        sampled(&mut file, size)?
    };
    let identity = format!("{:x}", Sha256::digest(label.as_bytes()));
    let decorate = |mut e: Event, n: usize| -> Result<Event, String> {
        e.event_ref = format!("artifact:{identity}:{hash}:{n}");
        e.fields.insert(
            if full { "artifact.sha256" } else { "artifact.sample_sha256" }.into(),
            json!(hash),
        );
        if !full {
            e.fields.insert(
                "artifact.hash_scope".into(),
                json!(format!("Primeiros e últimos {} KiB e tamanho", SAMPLE >> 10)),
            );
        }
        e.fields.insert("artifact.bytes".into(), json!(size));
        e.fields.insert("artifact.format".into(), json!(ext));
        if ext == "usn" {
            e.fields
                .insert("usn.stream_id".into(), json!(format!("{identity}:{hash}")));
        }
        if e.raw.is_empty() {
            e.raw = serde_json::to_string(&e.fields).map_err(|e| e.to_string())?;
        }
        Ok(e)
    };
    // Files that are only inventoried, or that a reader could not interpret,
    // still enter the case with their size, signature, identity and reason.
    let inventory = |reason: &str| {
        let kind = match data.get(..4) {
            _ if size == 0 => "Arquivo vazio",
            Some(b"PAGE") => "Windows kernel dump",
            Some(b"MDMP") => "Minidump",
            Some(b"ADSE") => "AD1",
            Some(b"EVF\x09") => "EWF",
            Some(b"FILE") => "NTFS FILE",
            Some(b"\x0a\x0d\x0d\x0a") => "PCAPNG",
            _ => "Assinatura não identificada",
        };
        event(
            "Inventário",
            "INVENTORY",
            format!("{kind} · {reason}"),
            None,
            0,
            json!({"artifact.signature":kind,"artifact.coverage":reason,"artifact.inventory_only":true}),
        )
    };
    let mut count = 0usize;
    // Hold one record back, so the budget marker lands on a real observation.
    let mut pending: Option<Event> = None;
    let mut sink_failed = false;
    let mut push = |e: Event| -> ResultRead {
        if count % 256 == 0 {
            operations::check()?;
        }
        if count >= MAX_RECORDS {
            return Err(STOP.into());
        }
        let e = decorate(e, count)?;
        count += 1;
        match pending.replace(e) {
            Some(previous) => emit(previous).inspect_err(|_| sink_failed = true),
            None => Ok(()),
        }
    };
    let outcome = if parse {
        match ext {
            "pf" => prefetch(&data, &mut push),
            "wer" => wer(&data, &mut push),
            "usn" => usn(&data, &mut push),
            "pcap" => pcap(&data, &mut push),
            _ => unreachable!(),
        }
    } else {
        push(inventory(if !structured {
            "Somente inventário"
        } else if size == 0 {
            "Sem conteúdo para ler"
        } else {
            "Acima do limite do leitor"
        }))
    };
    drop(push);
    if sink_failed {
        return outcome;
    }
    let last = match (pending, outcome) {
        (_, Err(e)) if operations::cancelled() => return Err(e),
        (Some(last), Ok(())) => last,
        (Some(mut last), Err(e)) if e == STOP => {
            last.fields.insert("log.read.truncated".into(), json!(true));
            last
        }
        // A cut capture or journal keeps the records read before the damage.
        (Some(mut last), Err(e)) if structured => {
            last.fields.insert("log.read.errors".into(), json!(1));
            last.fields.insert("log.read.error".into(), json!(e));
            last
        }
        // Nothing readable: a stray or damaged file must not sink a folder import.
        (None, Err(e)) if structured => {
            let mut item = decorate(inventory("Estrutura não reconhecida"), 0)?;
            item.fields.insert("log.read.errors".into(), json!(1));
            item.fields.insert("log.read.error".into(), json!(e));
            item
        }
        (_, Err(e)) => return Err(e),
        (None, Ok(())) => return Err("Nenhuma observação válida no artefato.".into()),
    };
    emit(last)
}

fn whole(file: &mut File, size: u64, keep: bool) -> Result<(Vec<u8>, String), String> {
    let mut data = Vec::new();
    let mut digest = Sha256::new();
    let mut block = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        operations::check()?;
        let n = file.read(&mut block).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > size {
            return Err("O tamanho do arquivo mudou durante a leitura.".into());
        }
        digest.update(&block[..n]);
        if keep || data.is_empty() {
            data.extend_from_slice(&block[..n]);
        }
    }
    if total != size {
        return Err("Leitura incompleta do artefato.".into());
    }
    Ok((data, format!("{:x}", digest.finalize())))
}

fn sampled(file: &mut File, size: u64) -> Result<(Vec<u8>, String), String> {
    let mut head = vec![0u8; SAMPLE];
    let mut tail = vec![0u8; SAMPLE];
    file.read_exact(&mut head).map_err(|e| e.to_string())?;
    operations::check()?;
    file.seek(SeekFrom::Start(size - SAMPLE as u64))
        .map_err(|e| e.to_string())?;
    file.read_exact(&mut tail).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    digest.update(size.to_le_bytes());
    digest.update(&head);
    digest.update(&tail);
    Ok((head, format!("{:x}", digest.finalize())))
}

fn wer(b: &[u8], emit: &mut Emit<'_>) -> ResultRead {
    let raw = if b.starts_with(&[255, 254]) {
        wide(&b[2..])
    } else if b.get(1) == Some(&0) {
        wide(b)
    } else {
        String::from_utf8_lossy(b)
            .trim_start_matches('\u{feff}')
            .to_owned()
    };
    let mut fields = serde_json::Map::new();
    for line in raw.lines() {
        if let Some((key, v)) = line.split_once('=') {
            if matches!(
                key,
                "EventType"
                    | "EventTime"
                    | "AppName"
                    | "AppPath"
                    | "ReportIdentifier"
                    | "FriendlyEventName"
                    | "AppSessionGuid"
                    | "OriginalFilename"
                    | "NsAppName"
            ) {
                fields.insert(key.to_owned(), json!(v));
            }
        }
    }
    let kind = fields
        .get("EventType")
        .and_then(Value::as_str)
        .ok_or("Relatório WER sem EventType")?;
    let app = fields
        .get("AppName")
        .or_else(|| fields.get("NsAppName"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let t = fields
        .get("EventTime")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok())
        .and_then(filetime);
    let mut e = event(
        "Windows Error Reporting",
        "WER",
        format!("{kind} · {app}"),
        t,
        0,
        Value::Object(fields),
    );
    e.raw = raw;
    emit(e)
}

// MS-XCA LZ77 + Huffman. Validate every bit fetch, back reference and output bound.
fn decompress(b: &[u8]) -> Result<Vec<u8>, String> {
    let size = u32le(b, 4)? as usize;
    if !(84..=16 * 1024 * 1024).contains(&size) {
        return Err(BAD.into());
    }
    let mut result = Vec::with_capacity(size);
    let mut p = 8;
    while result.len() < size {
        operations::check()?;
        let lengths = b.get(p..p + 256).ok_or(BAD)?;
        p += 256;
        let mut starts = [0u32; 16];
        let mut first = [0usize; 16];
        let mut counts = [0u32; 16];
        let mut symbols = Vec::with_capacity(512);
        let mut code = 0u32;
        for bits in 1..=15 {
            code *= 2;
            starts[bits] = code;
            first[bits] = symbols.len();
            for j in 0..512 {
                let length = (lengths[j / 2] >> (4 * (j % 2))) & 15;
                if length as usize == bits {
                    symbols.push(j);
                    counts[bits] += 1;
                    code += 1;
                }
            }
            if code > 1 << bits {
                return Err(BAD.into());
            }
        }
        let mut buffer = ((u16le(b, p)? as u32) << 16) | u16le(b, p + 2)? as u32;
        p += 4;
        let mut left = 32;
        let mut take = |n: usize, pos: &mut usize| -> Result<usize, String> {
            if n == 0 {
                return Ok(0);
            }
            let value = buffer >> (32 - n);
            buffer <<= n;
            left -= n;
            if left < 16 {
                buffer |= (u16le(b, *pos)? as u32) << (16 - left);
                left += 16;
                *pos += 2;
            }
            Ok(value as usize)
        };
        let end = size.min(result.len() + 65536);
        while result.len() < end {
            let mut prefix = 0;
            let mut symbol = None;
            for bits in 1..=15 {
                prefix = 2 * prefix + take(1, &mut p)? as u32;
                if let Some(idx) = prefix
                    .checked_sub(starts[bits])
                    .filter(|&idx| idx < counts[bits])
                {
                    symbol = Some(symbols[first[bits] + idx as usize]);
                    break;
                }
            }
            let s = symbol.ok_or(BAD)?;
            if s < 256 {
                result.push(s as u8);
                continue;
            }
            let bits = (s - 256) >> 4;
            let mut length = s & 15;
            if length == 15 {
                length += *b.get(p).ok_or(BAD)? as usize;
                p += 1;
                if length == 270 {
                    // MS-XCA: a 16-bit length, or a 32-bit one after a zero word.
                    length = u16le(b, p)? as usize;
                    p += 2;
                    if length == 0 {
                        length = u32le(b, p)? as usize;
                        p += 4;
                    }
                    if length < 15 {
                        return Err(BAD.into());
                    }
                }
            }
            let offset = (1usize << bits) + take(bits, &mut p)?;
            if offset > result.len() || length + 3 > size - result.len() {
                return Err(BAD.into());
            }
            for _ in 0..length + 3 {
                result.push(result[result.len() - offset]);
            }
        }
    }
    Ok(result)
}

fn prefetch(bytes: &[u8], emit: &mut Emit<'_>) -> ResultRead {
    let decoded;
    let b = if bytes.starts_with(b"MAM\x04") {
        decoded = decompress(bytes)?;
        decoded.as_slice()
    } else {
        bytes
    };
    if b.get(4..8) != Some(b"SCCA") || u32le(b, 12)? as usize != b.len() {
        return Err("Cabeçalho Prefetch inválido".into());
    }
    let version = u32le(b, 0)?;
    let (start, slots) = match version {
        17 => (120, 1),
        23 => (128, 1),
        26 | 30 | 31 => (128, 8),
        _ => return Err("Versão Prefetch não reconhecida".into()),
    };
    let name = wide(b.get(16..76).ok_or(BAD)?);
    if name.is_empty() {
        return Err(BAD.into());
    }
    let files = u32le(b, 100)? as usize;
    let len = u32le(b, 104)? as usize;
    let mut paths = Vec::new();
    let mut n = 0;
    if len > 0 {
        let paths_raw = b
            .get(files..files.checked_add(len).ok_or(BAD)?)
            .ok_or(BAD)?;
        let mut word = Vec::new();
        for pair in paths_raw.chunks_exact(2) {
            if pair == [0, 0] {
                if !word.is_empty() {
                    n += 1;
                    if paths.len() < 24 {
                        paths.push(wide(&word));
                    }
                    word.clear();
                }
            } else if word.len() < 512 {
                word.extend_from_slice(pair);
            }
        }
    }
    for slot in 0..slots {
        let pos = start + 8 * slot;
        let tick = u64le(b, pos)?;
        if let Some(ts) = filetime(tick) {
            emit(event(
                "Prefetch",
                "PREFETCH",
                format!("{name} · execução registrada"),
                Some(ts),
                pos,
                json!({"process.name":name,"prefetch.version":version,"prefetch.slot":slot,"prefetch.filetime":tick.to_string(),
          "prefetch.path_count":n,"prefetch.paths_sample":paths,"artifact.offset_basis":"uncompressed"}),
            ))?;
        }
    }
    Ok(())
}

fn usn(data: &[u8], emit: &mut Emit<'_>) -> ResultRead {
    let mut p = 0usize;
    while p < data.len() {
        if p % 65536 == 0 {
            operations::check()?;
        }
        let b = &data[p..];
        if b.starts_with(&[0; 8]) {
            p += 8;
            continue;
        }
        let size = u32le(b, 0)? as usize;
        if size < 64 || size % 8 != 0 || size > b.len() || u16le(b, 4)? != 2 || u16le(b, 6)? != 0 {
            return Err(format!("Registro USN V2 inválido no offset {p}"));
        }
        let b = &b[..size];
        let len = u16le(b, 56)? as usize;
        let start = u16le(b, 58)? as usize;
        if start < 60 || len % 2 != 0 || len == 0 || len > 510 || start % 2 != 0 {
            return Err(BAD.into());
        }
        let name = wide(b.get(start..start + len).ok_or(BAD)?);
        let flags = u32le(b, 40)?;
        let seq = u64le(b, 24)?;
        let tick = u64le(b, 32)?;
        let (code, kind) = match flags & 0x3000 {
            0x1000 => ("USN_OLD", "Nome anterior"),
            0x2000 => ("USN_NEW", "Novo nome"),
            _ => ("USN", "Alteração"),
        };
        emit(event(
            "NTFS USN",
            code,
            format!("{kind} · {name}"),
            filetime(tick),
            p,
            json!({
      "file.name":name,"file.reference":u64le(b,8)?.to_string(),"file.parent_reference":u64le(b,16)?.to_string(),
      "usn":seq.to_string(),"usn.length":size,"usn.flags":format!("0x{flags:08X}"),"usn.filetime":tick.to_string(),
      "usn.data_changed":flags&7!=0,"usn.deleted":flags&0x200!=0,"usn.created":flags&0x100!=0}),
        ))?;
        p += size;
    }
    Ok(())
}

fn pcap(b: &[u8], emit: &mut Emit<'_>) -> ResultRead {
    let (le, scale) = match b.get(..4) {
        Some(b"\xd4\xc3\xb2\xa1") => (true, 1000),
        Some(b"\xa1\xb2\xc3\xd4") => (false, 1000),
        Some(b"\x4d\x3c\xb2\xa1") => (true, 1_000_000),
        Some(b"\xa1\xb2\x3c\x4d") => (false, 1_000_000),
        _ => return Err("Cabeçalho PCAP não reconhecido".into()),
    };
    let word = |p| u32le(b, p).map(|v| if le { v } else { v.swap_bytes() });
    let version = if le { [2, 0, 4, 0] } else { [0, 2, 0, 4] };
    if b.get(4..8) != Some(&version[..]) || word(16)? == 0 {
        return Err("Versão ou limite PCAP inválido".into());
    }
    let link = word(20)? & 65535;
    let mut p = 24;
    while p < b.len() {
        let sec = word(p)?;
        let part = word(p + 4)?;
        let size = word(p + 8)? as usize;
        let wire = word(p + 12)?;
        // Writers may exceed the declared snapshot length; the file bound still holds.
        if size > (word(16)? as usize).max(262_144) || size > wire as usize || part >= 1000 * scale {
            return Err(BAD.into());
        }
        let end = (p + 16).checked_add(size).ok_or(BAD)?;
        let frame = b.get(p + 16..end).ok_or(BAD)?;
        let mut info = json!({"packet.captured":size,"packet.wire":wire,"packet.link_type":link,"packet.truncated":size<wire as usize});
        let l3 = match link {
            1 if frame.len() >= 14 => match &frame[12..14] {
                b"\x08\x00" | b"\x86\xdd" => &frame[14..],
                b"\x81\x00"
                    if frame.len() >= 18 && matches!(&frame[16..18], b"\x08\x00" | b"\x86\xdd") =>
                {
                    &frame[18..]
                }
                _ => &[][..],
            },
            101 => frame,
            _ => &[][..],
        };
        let mut label = "Quadro".to_string();
        let ip = match l3.first().map(|x| x >> 4) {
            Some(4) if l3.len() >= 20 && l3[0] & 15 >= 5 => {
                let addr = |i: usize| {
                    std::net::Ipv4Addr::new(l3[i], l3[i + 1], l3[i + 2], l3[i + 3]).to_string()
                };
                Some((
                    addr(12),
                    addr(16),
                    l3[9],
                    usize::from(l3[0] & 15) * 4,
                    l3[6] & 31 == 0 && l3[7] == 0,
                ))
            }
            Some(6) if l3.len() >= 40 => {
                let addr = |i: usize| {
                    let mut a = [0; 16];
                    a.copy_from_slice(&l3[i..i + 16]);
                    std::net::Ipv6Addr::from(a).to_string()
                };
                Some((addr(8), addr(24), l3[6], 40, true))
            }
            _ => None,
        };
        if let Some((a, d, proto, h, first)) = ip {
            label = format!("{a} → {d}");
            info["source.ip"] = json!(a);
            info["destination.ip"] = json!(d);
            info["network.iana_number"] = json!(proto);
            if matches!(proto, 6 | 17) && first && l3.len() >= h + 4 {
                info["network.transport"] = json!(if proto == 6 { "tcp" } else { "udp" });
                info["source.port"] = json!(u16::from_be_bytes([l3[h], l3[h + 1]]));
                info["destination.port"] = json!(u16::from_be_bytes([l3[h + 2], l3[h + 3]]));
            }
        }
        let ts = 1000 * i64::from(sec) + i64::from(part / scale);
        emit(event("PCAP", "PACKET", label, Some(ts), p, info))?;
        p = end;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(ext: &str, b: &[u8]) -> Result<Vec<Event>, String> {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("input");
        std::fs::write(&p, b).unwrap();
        let mut events = Vec::new();
        read(&p, "file", ext, &mut |e| {
            events.push(e);
            Ok(())
        })?;
        Ok(events)
    }
    fn unreadable(rows: &[Event]) -> bool {
        rows.len() == 1
            && rows[0].fields["artifact.inventory_only"] == true
            && rows[0].fields["log.read.errors"] == 1
            && rows[0].fields["artifact.sha256"].as_str().is_some_and(|h| h.len() == 64)
    }
    #[test]
    fn inventory_is_explicit_and_read_only() {
        let events = parse("dmp", b"MDMP sample").unwrap();
        assert_eq!(events[0].fields["artifact.inventory_only"], true);
        assert_eq!(events[0].fields["artifact.signature"], "Minidump");
        assert!(events[0].timestamp.is_none());
        assert_eq!(
            events[0].fields["artifact.sha256"].as_str().unwrap().len(),
            64
        );
        // Empty or foreign files in a scanned folder are inventoried, not fatal.
        let empty = parse("pf", b"").unwrap();
        assert_eq!(empty[0].fields["artifact.signature"], "Arquivo vazio");
        assert!(unreadable(&parse("wer", b"not a report").unwrap()));
    }
    #[test]
    fn prefetch_slots_and_wer_preserve_time() {
        let mut b = vec![0; 192];
        b[0] = 30;
        b[4..8].copy_from_slice(b"SCCA");
        b[12] = 192;
        b[16] = 65;
        let t = 133_000_000_000_000_000u64;
        b[128..136].copy_from_slice(&t.to_le_bytes());
        b[144..152].copy_from_slice(&(t + 10_000).to_le_bytes());
        let rows = parse("pf", &b).unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].event_ref, rows[1].event_ref);
        let w = parse(
            "wer",
            b"EventType=APPCRASH\nAppName=test.exe\nEventTime=133000000000000000",
        )
        .unwrap();
        assert_eq!(rows[0].timestamp, w[0].timestamp);
        // A literal-only XPRESS block with uniform eight-bit codes.
        let mut compressed = b"MAM\x04\xc0\0\0\0".to_vec();
        compressed.extend([0x88; 128]);
        compressed.extend([0; 128]);
        for pair in b.chunks_exact(2) {
            compressed.extend([pair[1], pair[0]])
        }
        compressed.extend([0; 4]);
        assert_eq!(parse("pf", &compressed).unwrap().len(), 2);
        assert!(unreadable(&parse("pf", &compressed[..270]).unwrap()));
        b[0] = 23;
        assert_eq!(parse("pf", &b).unwrap()[0].timestamp, w[0].timestamp);
    }
    #[test]
    fn usn_uses_full_width_references_and_rejects_invalid_lengths() {
        let mut b = vec![0; 128];
        for i in [0, 64] {
            b[i] = 64;
            b[i + 4] = 2;
            b[i + 15] = 224;
            b[i + 24] = i as u8;
            b[i + 41] = if i == 0 { 16 } else { 32 };
            b[i + 56] = 2;
            b[i + 58] = 60;
            b[i + 60] = 65 + i as u8;
        }
        let rows = parse("usn", &b).unwrap();
        assert_eq!(rows[0].code, "USN_OLD");
        assert_eq!(rows[1].code, "USN_NEW");
        assert_eq!(rows[0].fields["file.reference"], (224u64 << 56).to_string());
        b[56] = 30;
        assert!(unreadable(&parse("usn", &b).unwrap()));
    }
    fn usn_records(n: usize) -> Vec<u8> {
        let mut b = vec![0; 64 * n];
        for i in (0..n).map(|k| k * 64) {
            b[i] = 64;
            b[i + 4] = 2;
            b[i + 24] = i as u8;
            b[i + 56] = 2;
            b[i + 58] = 60;
            b[i + 60] = 65;
        }
        b
    }
    #[test]
    fn damaged_or_long_streams_keep_what_was_read() {
        let mut b = usn_records(2);
        b[64 + 4] = 9;
        let rows = parse("usn", &b).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].fields["log.read.errors"], 1);
        let rows = parse("usn", &usn_records(MAX_RECORDS + 2)).unwrap();
        assert_eq!(rows.len(), MAX_RECORDS);
        assert_eq!(rows[MAX_RECORDS - 1].fields["log.read.truncated"], true);
        assert!(rows[..MAX_RECORDS - 1].iter().all(|e| !e.fields.contains_key("log.read.truncated")));
    }
    #[test]
    fn large_inventory_is_sampled_and_labelled() {
        let mut big = vec![7u8; FULL_HASH_LIMIT as usize + 1];
        big[..4].copy_from_slice(b"MDMP");
        let first = parse("dmp", &big).unwrap();
        assert!(first[0].fields.get("artifact.sha256").is_none());
        assert_eq!(first[0].fields["artifact.signature"], "Minidump");
        let middle = big.len() / 2;
        big[middle] = 8;
        let same = parse("dmp", &big).unwrap();
        assert_eq!(first[0].fields["artifact.sample_sha256"], same[0].fields["artifact.sample_sha256"]);
        big.push(0);
        assert_ne!(first[0].fields["artifact.sample_sha256"], parse("dmp", &big).unwrap()[0].fields["artifact.sample_sha256"]);
    }
    #[test]
    fn packet_reader_discards_payload() {
        let mut b = vec![0u8; 24 + 16 + 14 + 20 + 8];
        b[..4].copy_from_slice(b"\xd4\xc3\xb2\xa1");
        b[4] = 2;
        b[6] = 4;
        b[16] = 64;
        b[20] = 1;
        b[32] = 42;
        b[36] = 42;
        b[52] = 8;
        b[54] = 0x45;
        b[63] = 17;
        b[66] = 10;
        b[70] = 11;
        b[77] = 53;
        let rows = parse("pcap", &b).unwrap();
        assert_eq!(rows[0].fields["source.ip"], "10.0.0.0");
        assert_eq!(rows[0].fields["destination.port"], 53);
        b.pop();
        assert!(unreadable(&parse("pcap", &b).unwrap()));
    }
}
