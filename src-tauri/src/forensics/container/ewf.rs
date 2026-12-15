//! Expert Witness Format (EnCase `.E01`, also written by FTK Imager and ewfacquire).
//! Segments are found by name; chunks are decompressed on demand and cached.

use super::ContainerInfo;
use crate::forensics::io::{is_file, open_file, read_exact_at, read_vec, BlockDevice, Blocks, Shared, Source};
use crate::forensics::util::{asciiz, u32le, u64le, utf16};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const SIGNATURE: &[u8; 8] = b"EVF\x09\x0d\x0a\xff\x00";
pub const LOGICAL: &[u8; 8] = b"LVF\x09\x0d\x0a\xff\x00";
pub const EWF2: &[u8; 8] = b"EVF2\x0d\x0a\x81\x00";

#[derive(Clone, Copy)]
struct Chunk {
    segment: u16,
    offset: u64,
    size: u32,
    compressed: bool,
}

pub struct Ewf {
    files: Vec<Shared>,
    chunks: Vec<Chunk>,
    chunk_size: usize,
    media_size: u64,
}

impl BlockDevice for Ewf {
    fn block_size(&self) -> usize {
        self.chunk_size
    }
    fn len(&self) -> u64 {
        self.media_size
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let want = (self.media_size - index * self.chunk_size as u64).min(self.chunk_size as u64) as usize;
        let Some(c) = self.chunks.get(index as usize) else {
            out.resize(want, 0);
            return Ok(());
        };
        let file = &self.files[c.segment as usize];
        let raw = read_vec(file, c.offset, c.size as usize)?;
        out.clear();
        let inflated = c.compressed && raw.first() == Some(&0x78) && {
            let mut d = flate2::read::ZlibDecoder::new(&raw[..]);
            d.by_ref().take(self.chunk_size as u64).read_to_end(out).is_ok()
        };
        if c.compressed && !inflated && raw.len() < want {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("o bloco {index} do E01 não pôde ser descompactado")));
        }
        if !inflated {
            out.clear();
            out.extend_from_slice(&raw[..raw.len().min(self.chunk_size)]);
        }
        out.resize(want, 0);
        Ok(())
    }
}

/// Name of segment `n` (1-based) following `first` (`.E01` → `.E02` … `.E99` → `.EAA` …).
pub fn segment_name(first: &Path, n: u32) -> Option<PathBuf> {
    let ext = first.extension()?.to_str()?;
    let lower = ext.chars().next()?.is_ascii_lowercase();
    let lead = ext.chars().next()?.to_ascii_uppercase();
    let name = if n < 100 {
        format!("{lead}{n:02}")
    } else {
        let i = n - 100;
        let first = (lead as u8).checked_add((i / 676) as u8)? as char;
        let second = (b'A' + ((i / 26) % 26) as u8) as char;
        let third = (b'A' + (i % 26) as u8) as char;
        if !first.is_ascii_uppercase() {
            return None;
        }
        format!("{first}{second}{third}")
    };
    Some(first.with_extension(if lower { name.to_ascii_lowercase() } else { name }))
}

struct Pending {
    sectors_end: Option<u64>,
}

pub fn open(first: &Path, info: &mut ContainerInfo) -> Result<Arc<dyn Source>, String> {
    let mut files = Vec::new();
    let mut chunks: Vec<Chunk> = Vec::new();
    let (mut chunk_count, mut sectors_per_chunk, mut bytes_per_sector, mut sector_count) = (0u64, 0u64, 0u64, 0u64);
    let mut done = false;
    let mut n = 1u32;
    let mut path = first.to_path_buf();
    while !done {
        let file = open_file(&path).map_err(|e| format!("Não foi possível abrir o segmento {}: {e}", path.display()))?;
        let mut head = [0u8; 13];
        read_exact_at(&file, 0, &mut head).map_err(|_| format!("Segmento {} vazio ou truncado.", path.display()))?;
        if &head[..8] != SIGNATURE {
            return Err(format!("{} não é um segmento E01.", path.display()));
        }
        let seg_index = files.len() as u16;
        info.segments.push(path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
        let mut off = 13u64;
        let mut pending = Pending { sectors_end: None };
        let mut next_segment = false;
        let mut guard = 0;
        loop {
            guard += 1;
            if guard > 1_000_000 || off + 76 > file.len() {
                info.warnings.push(format!("Segmento {} termina sem a seção final.", info.segments.last().cloned().unwrap_or_default()));
                done = true;
                break;
            }
            let d = read_vec(&file, off, 76).map_err(|e| e.to_string())?;
            let kind = asciiz(&d[..16]);
            let next = u64le(&d, 16);
            let size = u64le(&d, 24);
            let data = off + 76;
            let data_len = size.saturating_sub(76);
            match kind.as_str() {
                "header2" | "header" if info.metadata.is_empty() => {
                    if let Ok(raw) = read_vec(&file, data, data_len.min(1 << 20) as usize) {
                        let mut text = Vec::new();
                        if flate2::read::ZlibDecoder::new(&raw[..]).take(1 << 20).read_to_end(&mut text).is_ok() {
                            let decoded = if kind == "header2" { utf16(text.strip_prefix(&[0xff, 0xfe]).unwrap_or(&text)) } else { String::from_utf8_lossy(&text).into_owned() };
                            info.metadata = header_fields(&decoded, kind == "header2");
                        }
                    }
                }
                "volume" | "disk" | "data" if chunk_count == 0 => {
                    let v = read_vec(&file, data, data_len.min(1052) as usize).map_err(|e| e.to_string())?;
                    chunk_count = u32le(&v, 4) as u64;
                    sectors_per_chunk = u32le(&v, 8) as u64;
                    bytes_per_sector = u32le(&v, 12) as u64;
                    // The SMART (EWF-S01) layout keeps a 32-bit sector count.
                    sector_count = if data_len == 94 { u32le(&v, 16) as u64 } else { u64le(&v, 16) };
                    if v.len() >= 53 && data_len != 94 {
                        info.compressed = v[52] != 0;
                    }
                }
                "sectors" => pending.sectors_end = Some(off + size),
                "table" => {
                    let t = read_vec(&file, data, data_len.min(64 << 20) as usize).map_err(|e| e.to_string())?;
                    let count = u32le(&t, 0) as usize;
                    let base = u64le(&t, 8);
                    let entries = count.min(t.len().saturating_sub(24) / 4);
                    let end = pending.sectors_end.unwrap_or(off);
                    let mut overflow = false;
                    let mut previous = 0u64;
                    let mut offsets = Vec::with_capacity(entries);
                    for i in 0..entries {
                        let e = u32le(&t, 24 + i * 4);
                        let mut offset = base + (e & 0x7fff_ffff) as u64;
                        // EnCase 6.7 wrote offsets past 2 GiB without the flag bit.
                        if !overflow && i > 0 && offset < previous {
                            overflow = true;
                        }
                        if overflow {
                            offset = base + e as u64;
                        }
                        previous = offset;
                        offsets.push((offset, !overflow && e & 0x8000_0000 != 0, overflow));
                    }
                    for i in 0..offsets.len() {
                        let (start, compressed, unflagged) = offsets[i];
                        let stop = offsets.get(i + 1).map(|o| o.0).unwrap_or(end);
                        let size = stop.saturating_sub(start).min(u32::MAX as u64) as u32;
                        chunks.push(Chunk { segment: seg_index, offset: start, size, compressed: compressed || unflagged });
                    }
                    pending.sectors_end = None;
                }
                "hash" => {
                    if let Ok(h) = read_vec(&file, data, 16) {
                        push_hash(info, "MD5", &h);
                    }
                }
                "digest" => {
                    if let Ok(h) = read_vec(&file, data, 36) {
                        push_hash(info, "MD5", &h[..16]);
                        push_hash(info, "SHA-1", &h[16..36]);
                    }
                }
                "error2" => {
                    if let Ok(h) = read_vec(&file, data, 4) {
                        let errors = u32le(&h, 0);
                        if errors > 0 {
                            info.warnings.push(format!("A aquisição registrou {errors} trecho(s) com erro de leitura do disco original."));
                        }
                    }
                }
                "next" => {
                    next_segment = true;
                    break;
                }
                "done" => {
                    done = true;
                    break;
                }
                _ => {}
            }
            if next <= off {
                done = true;
                break;
            }
            off = next;
        }
        files.push(file);
        if next_segment && !done {
            n += 1;
            match segment_name(first, n) {
                Some(p) if is_file(&p) => path = p,
                _ => {
                    info.warnings.push(format!("Faltam segmentos a partir do nº {n}; o restante da mídia aparece zerado."));
                    break;
                }
            }
        }
    }
    if bytes_per_sector == 0 || sectors_per_chunk == 0 {
        return Err("O E01 não tem a seção de volume; não é possível saber o tamanho da mídia.".into());
    }
    let chunk_size = (sectors_per_chunk * bytes_per_sector) as usize;
    let media_size = if sector_count > 0 { sector_count * bytes_per_sector } else { chunk_count * chunk_size as u64 };
    if (chunks.len() as u64) < chunk_count {
        info.warnings.push(format!("A tabela do E01 lista {} de {} blocos; o restante aparece zerado.", chunks.len(), chunk_count));
    }
    // The last chunk of a table may be followed by its 4-byte checksum or by other sections:
    // bound uncompressed chunks to the chunk size (+ checksum).
    for c in chunks.iter_mut() {
        if !c.compressed {
            c.size = c.size.min(chunk_size as u32 + 4);
        }
    }
    info.format = "E01 (Expert Witness)".into();
    info.media_size = media_size;
    info.sector_size = bytes_per_sector as u32;
    let ewf = Ewf { files, chunks, chunk_size, media_size };
    Ok(Arc::new(Blocks::new(ewf, 256)))
}

fn push_hash(info: &mut ContainerInfo, name: &str, h: &[u8]) {
    if h.iter().all(|&b| b == 0) || info.stored_hashes.iter().any(|(n, _)| n == name) {
        return;
    }
    info.stored_hashes.push((name.into(), crate::forensics::util::hex(h)));
}

/// Case fields of the `header`/`header2` text: line 3 names, line 4 values.
fn header_fields(text: &str, unix_dates: bool) -> Vec<(String, String)> {
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let Some(pos) = lines.iter().position(|l| *l == "main") else { return Vec::new() };
    let (Some(keys), Some(values)) = (lines.get(pos + 1), lines.get(pos + 2)) else { return Vec::new() };
    let mut out = Vec::new();
    for (k, v) in keys.split('\t').zip(values.split('\t')) {
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        let label = match k {
            "c" => "Caso",
            "n" => "Evidência",
            "a" => "Descrição",
            "e" => "Examinador",
            "t" => "Notas",
            "av" => "Programa de aquisição",
            "ov" => "Sistema de aquisição",
            "m" => "Adquirida em",
            "u" => "Data do sistema",
            "md" => "Modelo do disco",
            "sn" => "Número de série",
            "l" => "Rótulo do dispositivo",
            _ => continue,
        };
        let value = if matches!(k, "m" | "u") { date_value(v, unix_dates) } else { v.to_string() };
        out.push((label.to_string(), value));
    }
    out
}

fn date_value(v: &str, unix: bool) -> String {
    if unix {
        if let Ok(secs) = v.parse::<i64>() {
            return crate::forensics::util::unix_iso(secs).unwrap_or_else(|| v.to_string());
        }
    }
    // "2026 12 14 10 20 30" in the acquiring machine's local time.
    let p: Vec<&str> = v.split_whitespace().collect();
    if p.len() == 6 {
        return format!("{}-{:0>2}-{:0>2} {:0>2}:{:0>2}:{:0>2} (hora local da aquisição)", p[0], p[1], p[2], p[3], p[4], p[5]);
    }
    v.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_names_follow_libewf() {
        let p = Path::new("disk.E01");
        assert_eq!(segment_name(p, 2).unwrap(), Path::new("disk.E02"));
        assert_eq!(segment_name(p, 99).unwrap(), Path::new("disk.E99"));
        assert_eq!(segment_name(p, 100).unwrap(), Path::new("disk.EAA"));
        assert_eq!(segment_name(p, 127).unwrap(), Path::new("disk.EBB"));
        assert_eq!(segment_name(Path::new("x.e01"), 3).unwrap(), Path::new("x.e03"));
    }

    #[test]
    fn header_text_becomes_case_fields() {
        let text = "1\nmain\nc\tn\ta\te\tt\tav\tov\tm\tu\tp\tr\n42\tHD-1\tNotebook\tAna\t\t20140816\tLinux\t1765700000\t1765700000\t0\tf\n";
        let f = header_fields(text, true);
        assert_eq!(f[0], ("Caso".into(), "42".into()));
        assert!(f.iter().any(|(k, v)| k == "Adquirida em" && v.starts_with("2025-12-14")));
    }
}
