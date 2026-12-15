//! Recovery by signature from free space, swap/pagefile or memory: finds what was
//! deleted without needing file system metadata. EVTX chunks become valid `.evtx`
//! files; other formats are cut by their own structure when possible.

use super::io::{read_some, Source};
use super::util::{filetime_iso, u16be, u16le, u32be, u32le, u64le};
use regex::bytes::Regex;
use serde::Serialize;
use std::sync::LazyLock;

pub const EVTX_CHUNK: usize = 65536;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    pub kind: &'static str,
    pub label: String,
    pub offset: u64,
    pub size: u64,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct Kinds {
    pub evtx: bool,
    pub mft: bool,
    pub registry: bool,
    pub sqlite: bool,
    pub documents: bool,
    pub images: bool,
    pub executables: bool,
    pub shortcuts: bool,
    pub prefetch: bool,
    pub text_logs: bool,
}

impl Kinds {
    pub fn all() -> Self {
        Kinds { evtx: true, mft: true, registry: true, sqlite: true, documents: true, images: true, executables: true, shortcuts: true, prefetch: true, text_logs: true }
    }
    pub fn logs_only() -> Self {
        Kinds { evtx: true, mft: true, registry: false, sqlite: false, documents: false, images: false, executables: false, shortcuts: false, prefetch: true, text_logs: true }
    }
}

/// What the scan hands to the caller: the descriptor and how to read its bytes.
pub struct Hit {
    pub found: Found,
    /// Bytes to save (already assembled for EVTX chunks and text regions).
    pub bytes: Option<Vec<u8>>,
}

const BLOCK: usize = 4 << 20;
const ALIGN: usize = 512;

static LOG_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}|\S+ \S+ \S+ \[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}|\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}|<\d{1,3}>|\{.{0,40}\x22(?:@?timestamp|time|date)\x22)").unwrap()
});

/// Scans `ranges` of `src` (byte ranges); `visit` gets each hit as soon as it is found.
pub fn scan(src: &dyn Source, ranges: &[(u64, u64)], kinds: Kinds, label: &'static str, visit: &mut dyn FnMut(Hit) -> Result<(), String>) -> Result<u64, String> {
    let total: u64 = ranges.iter().map(|r| r.1).sum();
    let mut done = 0u64;
    let mut text: Option<(u64, Vec<u8>, usize)> = None;
    let mut hits = 0u64;
    for &(start, len) in ranges {
        let mut pos = start;
        let end = start + len;
        // Skip zones already consumed by a structured hit.
        let mut skip_to = start;
        while pos < end {
            crate::operations::check()?;
            let want = ((end - pos) as usize).min(BLOCK);
            let block = read_some(src, pos, want + EVTX_CHUNK).map_err(|e| e.to_string())?;
            let usable = want.min(block.len());
            let mut i = 0;
            while i < usable {
                let at = pos + i as u64;
                if at < skip_to {
                    i += ALIGN;
                    continue;
                }
                let rest = &block[i..];
                if let Some((hit, consumed)) = probe(src, at, rest, kinds) {
                    if let Some((o, buf, _)) = text.take() {
                        hits += 1;
                        visit(text_hit(o, buf))?;
                    }
                    hits += 1;
                    skip_to = at + consumed.max(ALIGN as u64);
                    visit(hit)?;
                }
                if kinds.text_logs && i % 4096 == 0 {
                    let page = &block[i..(i + 4096).min(block.len())];
                    let qualifies = page.len() == 4096 && is_log_text(page);
                    match (&mut text, qualifies) {
                        (Some((_, buf, _)), true) if buf.len() < 64 << 20 => buf.extend_from_slice(page),
                        (Some(_), _) => {
                            let (o, buf, _) = text.take().unwrap();
                            hits += 1;
                            visit(text_hit(o, buf))?;
                            if qualifies {
                                text = Some((at, page.to_vec(), 0));
                            }
                        }
                        (None, true) => text = Some((at, page.to_vec(), 0)),
                        (None, false) => {}
                    }
                }
                i += ALIGN;
            }
            pos += usable as u64;
            done += usable as u64;
            crate::operations::report_progress("recuperação", "carve", label, (done >> 20) as usize, (total >> 20).max(1) as usize, "MB", hits as usize);
            if usable == 0 {
                break;
            }
        }
        if let Some((o, buf, _)) = text.take() {
            hits += 1;
            visit(text_hit(o, buf))?;
        }
    }
    Ok(hits)
}

fn is_log_text(page: &[u8]) -> bool {
    let printable = page.iter().filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b) || b >= 0xc0).count();
    if printable * 100 < page.len() * 97 || !page.contains(&b'\n') {
        return false;
    }
    LOG_LINE.find_iter(page).take(3).count() >= 3
}

fn text_hit(offset: u64, mut buf: Vec<u8>) -> Hit {
    while buf.last() == Some(&0) {
        buf.pop();
    }
    let lines = buf.iter().filter(|&&b| b == b'\n').count() as u64;
    Hit {
        found: Found { kind: "log-text", label: "Trecho de log em texto".into(), offset, size: buf.len() as u64, detail: format!("{lines} linhas"), first: None, last: None, count: Some(lines) },
        bytes: Some(buf),
    }
}

/// Recognises a structure at `at`; returns the hit and how many bytes it covers.
fn probe(src: &dyn Source, at: u64, b: &[u8], k: Kinds) -> Option<(Hit, u64)> {
    let sig = |s: &[u8]| b.starts_with(s);
    if k.evtx && sig(b"ElfChnk\0") {
        return evtx_chunk(at, b).map(|h| (h, EVTX_CHUNK as u64));
    }
    if k.mft && sig(b"FILE") && u16le(b, 4) == 0x30 && matches!(u16le(b, 20), 0x38 | 0x30) {
        return mft_record(at, b).map(|h| (h, 1024));
    }
    if k.registry && sig(b"regf") && u32le(b, 20) == 1 {
        let size = u32le(b, 40) as u64 + 4096;
        if (8192..1 << 31).contains(&size) {
            return Some((cut(src, at, size, "registry", "Colmeia do registro (hive)", format!("{}", super::util::utf16z(&b[48..112]))), size));
        }
    }
    if k.sqlite && sig(b"SQLite format 3\0") {
        let page = match u16be(b, 16) {
            1 => 65536,
            p => p as u64,
        };
        let size = page * u32be(b, 28) as u64;
        if page >= 512 && size > 0 && size < 2 << 30 {
            return Some((cut(src, at, size, "sqlite", "Banco SQLite", "histórico de navegador, mensageiros e aplicativos costumam usar".into()), size));
        }
    }
    if k.prefetch && (b.get(4..8) == Some(b"SCCA") && matches!(u32le(b, 0), 17 | 23 | 26 | 30 | 31)) {
        let size = u32le(b, 12) as u64;
        if (256..8 << 20).contains(&size) {
            let name = super::util::utf16z(&b[16..76]);
            return Some((cut(src, at, size, "prefetch", "Prefetch", name), size));
        }
    }
    if k.prefetch && sig(b"MAM\x04") {
        let size = 256 << 10;
        return Some((cut(src, at, size, "prefetch", "Prefetch compactado (Windows 10+)", format!("{} bytes descompactados", u32le(b, 4))), 4096));
    }
    if k.shortcuts && sig(&[0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]) {
        if let Some(size) = lnk_size(b) {
            return Some((cut(src, at, size, "lnk", "Atalho (LNK)", filetime_iso(u64le(b, 28)).map(|t| format!("alvo criado em {t}")).unwrap_or_default()), size));
        }
    }
    if k.executables && sig(b"MZ") {
        if let Some(size) = pe_size(b) {
            return Some((cut(src, at, size, "pe", "Executável/biblioteca (PE)", String::new()), size));
        }
    }
    if k.documents && sig(b"%PDF-") {
        let size = until(src, at, b"%%EOF", 64 << 20).map(|e| e + 5)?;
        return Some((cut(src, at, size, "pdf", "Documento PDF", String::new()), size));
    }
    if k.documents && sig(b"PK\x03\x04") {
        let size = until(src, at, b"PK\x05\x06", 128 << 20).map(|e| e + 22)?;
        let kind = if b[30..30 + (u16le(b, 26) as usize).min(64)].starts_with(b"[Content_Types].xml") { "Documento Office (docx/xlsx/pptx)" } else { "Arquivo ZIP" };
        return Some((cut(src, at, size, "zip", kind, String::new()), size));
    }
    if k.images && sig(b"\xFF\xD8\xFF") && matches!(b[3], 0xE0 | 0xE1 | 0xDB | 0xEE) {
        let size = until(src, at, b"\xFF\xD9", 32 << 20).map(|e| e + 2)?;
        if size > 1024 {
            return Some((cut(src, at, size, "jpg", "Imagem JPEG", String::new()), size));
        }
    }
    if k.images && sig(b"\x89PNG\r\n\x1a\n") {
        let size = until(src, at, b"IEND\xAE\x42\x60\x82", 32 << 20).map(|e| e + 8)?;
        return Some((cut(src, at, size, "png", "Imagem PNG", String::new()), size));
    }
    None
}

fn cut(src: &dyn Source, at: u64, size: u64, kind: &'static str, label: &str, detail: String) -> Hit {
    let bytes = read_some(src, at, size.min(256 << 20) as usize).ok();
    Hit { found: Found { kind, label: label.into(), offset: at, size, detail, first: None, last: None, count: None }, bytes }
}

/// Position of `needle` after `at`, searching at most `limit` bytes.
fn until(src: &dyn Source, at: u64, needle: &[u8], limit: u64) -> Option<u64> {
    let finder = memchr::memmem::Finder::new(needle);
    let mut off = 0u64;
    while off < limit {
        let chunk = read_some(src, at + off, (1 << 20) + needle.len()).ok()?;
        if chunk.len() <= needle.len() {
            return None;
        }
        if let Some(p) = finder.find(&chunk[if off == 0 { 1 } else { 0 }..]) {
            return Some(off + p as u64 + if off == 0 { 1 } else { 0 });
        }
        off += (chunk.len() - needle.len()) as u64;
    }
    None
}

fn pe_size(b: &[u8]) -> Option<u64> {
    let pe = u32le(b, 60) as usize;
    if pe < 64 || pe > 4096 || b.get(pe..pe + 4) != Some(b"PE\0\0") {
        return None;
    }
    let sections = u16le(b, pe + 6) as usize;
    let opt = u16le(b, pe + 20) as usize;
    let table = pe + 24 + opt;
    let mut end = 0u64;
    for i in 0..sections.min(96) {
        let s = table + i * 40;
        if s + 40 > b.len() {
            return None;
        }
        end = end.max(u32le(b, s + 20) as u64 + u32le(b, s + 16) as u64);
    }
    (end > 0 && end < 512 << 20).then_some(end)
}

/// Exact size of a shell link from its own length fields.
fn lnk_size(b: &[u8]) -> Option<u64> {
    let flags = u32le(b, 20);
    let mut p = 76usize;
    if flags & 0x1 != 0 {
        p += 2 + u16le(b, p) as usize;
    }
    if flags & 0x2 != 0 {
        p += u32le(b, p) as usize;
    }
    let unicode = flags & 0x80 != 0;
    for bit in [0x4, 0x8, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            let n = u16le(b, p) as usize;
            p += 2 + if unicode { n * 2 } else { n };
        }
    }
    for _ in 0..64 {
        let size = u32le(b, p) as usize;
        if size < 4 {
            p += 4;
            return (p < 1 << 20).then_some(p as u64);
        }
        p += size;
        if p >= b.len() {
            return None;
        }
    }
    None
}

fn evtx_chunk(at: u64, b: &[u8]) -> Option<Hit> {
    if b.len() < EVTX_CHUNK || u32le(b, 40) != 128 {
        return None;
    }
    let free = u32le(b, 48) as usize;
    if !(512..=EVTX_CHUNK).contains(&free) {
        return None;
    }
    let (first_id, last_id) = (u64le(b, 24), u64le(b, 32));
    let mut times = Vec::new();
    let mut p = 512;
    let mut records = 0u64;
    while p + 24 <= free {
        if &b[p..p + 4] != b"\x2a\x2a\x00\x00" {
            break;
        }
        let size = u32le(b, p + 4) as usize;
        if size < 24 || p + size > EVTX_CHUNK {
            break;
        }
        records += 1;
        if let Some(t) = filetime_iso(u64le(b, p + 16)) {
            times.push(t);
        }
        p += size;
    }
    if records == 0 {
        return None;
    }
    times.sort();
    Some(Hit {
        found: Found {
            kind: "evtx",
            label: "Bloco de log de eventos (EVTX)".into(),
            offset: at,
            size: EVTX_CHUNK as u64,
            detail: format!("registros {first_id}–{last_id}"),
            first: times.first().cloned(),
            last: times.last().cloned(),
            count: Some(records),
        },
        bytes: Some(b[..EVTX_CHUNK].to_vec()),
    })
}

fn mft_record(at: u64, b: &[u8]) -> Option<Hit> {
    let size = 1024.min(b.len());
    let mut rec = b[..size].to_vec();
    super::fs::ntfs::fixup(&mut rec, 512);
    let attrs = super::fs::ntfs::attributes(&rec);
    let name = attrs.iter().filter(|a| a.kind == 0x30).filter_map(|a| a.resident.as_deref().and_then(super::fs::ntfs::file_name)).find(|f| f.namespace != 2)?;
    let si = attrs.iter().find(|a| a.kind == 0x10).and_then(|a| a.resident.clone()).unwrap_or_default();
    let data = attrs.iter().find(|a| a.kind == 0x80 && a.name.is_empty());
    let in_use = u16le(&rec, 22) & 1 != 0;
    Some(Hit {
        found: Found {
            kind: "mft",
            label: "Registro MFT fora da MFT".into(),
            offset: at,
            size: 1024,
            detail: format!("{}{} · {} bytes{}", name.name, if u16le(&rec, 22) & 2 != 0 { " (pasta)" } else { "" }, data.map(|d| d.size).unwrap_or(name.size), if in_use { "" } else { " · marcado como apagado" }),
            first: filetime_iso(u64le(&si, 0)).or_else(|| filetime_iso(name.times[0])),
            last: filetime_iso(u64le(&si, 8)).or_else(|| filetime_iso(name.times[1])),
            count: None,
        },
        bytes: Some(rec),
    })
}

/// A valid `.evtx` file made of recovered chunks (file header rebuilt).
pub fn evtx_file(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut h = vec![0u8; 4096];
    h[..8].copy_from_slice(b"ElfFile\0");
    h[16..24].copy_from_slice(&(chunks.len().saturating_sub(1) as u64).to_le_bytes());
    let next = chunks.iter().map(|c| u64le(c, 32)).max().unwrap_or(0) + 1;
    h[24..32].copy_from_slice(&next.to_le_bytes());
    h[32..36].copy_from_slice(&128u32.to_le_bytes());
    h[36..38].copy_from_slice(&1u16.to_le_bytes());
    h[38..40].copy_from_slice(&3u16.to_le_bytes());
    h[40..42].copy_from_slice(&4096u16.to_le_bytes());
    h[42..44].copy_from_slice(&(chunks.len().min(u16::MAX as usize) as u16).to_le_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(&h[..120]);
    h[124..128].copy_from_slice(&crc.sum().to_le_bytes());
    let mut out = h;
    for c in chunks {
        let start = out.len();
        out.extend_from_slice(&c[..EVTX_CHUNK.min(c.len())]);
        out.resize(start + EVTX_CHUNK, 0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_text_pages_are_recognised() {
        let mut page = Vec::new();
        while page.len() < 4096 {
            page.extend_from_slice(b"2026-12-01 10:00:00 sshd[42]: Failed password for root from 203.0.113.9\n");
        }
        page.truncate(4096);
        assert!(is_log_text(&page));
        assert!(!is_log_text(&[0u8; 4096]));
        let lnk_head = [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
        let mut lnk = lnk_head.to_vec();
        lnk.resize(76, 0);
        lnk.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(lnk_size(&lnk), Some(80));
    }

    #[test]
    fn rebuilt_evtx_header_is_consistent() {
        let mut chunk = vec![0u8; EVTX_CHUNK];
        chunk[..8].copy_from_slice(b"ElfChnk\0");
        chunk[32..40].copy_from_slice(&41u64.to_le_bytes());
        let file = evtx_file(&[chunk.clone(), chunk]);
        assert_eq!(file.len(), 4096 + 2 * EVTX_CHUNK);
        assert_eq!(u64le(&file, 24), 42);
        assert_eq!(&file[4096..4104], b"ElfChnk\0");
    }
}
