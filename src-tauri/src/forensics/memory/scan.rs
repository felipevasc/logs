//! Indicators in raw memory (or any byte range): URLs, domains, IP addresses,
//! e-mail addresses and command lines, in ASCII and UTF-16 strings.

use crate::forensics::io::{read_some, Source};
use regex::Regex;
use serde::Serialize;
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Indicator {
    pub kind: &'static str,
    pub value: String,
    pub count: u64,
    pub first_offset: u64,
    /// Private address, well-known vendor domain…: shown, but not highlighted.
    pub common: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

static URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:https?|ftp)://[a-z0-9][a-z0-9\-._~%]*(?::\d{1,5})?(?:/[^\s\x22'<>\\^`{|}]*)?").unwrap());
static EMAIL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,12}\b").unwrap());
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?").unwrap());

const COMMON_DOMAINS: [&str; 34] = [
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net", "msftncsi.com", "msn.com", "bing.com", "skype.com", "azure.com", "azureedge.net", "digicert.com", "verisign.com", "symantec.com", "globalsign.com", "sectigo.com", "w3.org", "xmlsoap.org", "openxmlformats.org", "apache.org", "mozilla.org", "mozilla.com", "google.com", "gstatic.com", "googleapis.com", "adobe.com", "apple.com", "ubuntu.com", "debian.org", "purl.org", "oasis-open.org", "letsencrypt.org", "msedge.net",
];

const COMMANDS: [&str; 24] = [
    "powershell", "pwsh", "cmd.exe /c", "cmd /c", "rundll32", "regsvr32", "mshta", "certutil", "bitsadmin", "wmic ", "schtasks", "net user", "net localgroup", "vssadmin", "bcdedit", "wevtutil", "invoke-", "iex(", "/bin/sh -c", "/bin/bash -c", "bash -i", "wget http", "curl http", "nc -e",
];

pub fn domain_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', ':', '?', '#']).next()?.to_ascii_lowercase();
    (host.contains('.') && !host.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(host)
}

fn common_domain(host: &str) -> bool {
    COMMON_DOMAINS.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")))
}

fn ip_class(ip: &str) -> Option<(bool, &'static str)> {
    let addr: std::net::Ipv4Addr = ip.split(':').next()?.parse().ok()?;
    let o = addr.octets();
    if o[0] == 0 || o[0] >= 224 || addr.is_broadcast() {
        return None;
    }
    Some(if addr.is_loopback() {
        (true, "local")
    } else if addr.is_private() || addr.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1])) {
        (true, "rede interna")
    } else {
        (false, "endereço público")
    })
}

#[derive(Default)]
pub struct Collector {
    map: HashMap<(&'static str, String), Indicator>,
    pub truncated: bool,
}

impl Collector {
    fn add(&mut self, kind: &'static str, value: String, offset: u64, common: bool, note: Option<String>) {
        if let Some(i) = self.map.get_mut(&(kind, value.clone())) {
            i.count += 1;
            return;
        }
        if self.map.len() >= 250_000 {
            self.truncated = true;
            return;
        }
        self.map.insert((kind, value.clone()), Indicator { kind, value, count: 1, first_offset: offset, common, note });
    }

    /// Examines one string found at `offset`.
    pub fn string(&mut self, s: &str, offset: u64) {
        for m in URL.find_iter(s) {
            let url = m.as_str().trim_end_matches(['.', ',', ')', ';', ']']);
            if url.len() > 512 || url.len() < 11 {
                continue;
            }
            let host = domain_of(url);
            let common = host.as_deref().map(common_domain).unwrap_or(false);
            self.add("url", url.to_string(), offset + m.start() as u64, common, None);
            if let Some(h) = host {
                self.add("domain", h, offset + m.start() as u64, common, None);
            }
        }
        for m in EMAIL.find_iter(s) {
            let v = m.as_str().to_ascii_lowercase();
            let domain = v.split('@').nth(1).unwrap_or("");
            // Skip things like "a@2x.png" and assembly names.
            if domain.ends_with(".png") || domain.ends_with(".dll") || domain.ends_with(".exe") || domain.ends_with(".jpg") {
                continue;
            }
            let common = common_domain(domain);
            self.add("email", v, offset + m.start() as u64, common, None);
        }
        let bytes = s.as_bytes();
        for m in IPV4.find_iter(s) {
            let (a, b) = (m.start(), m.end());
            let before = a.checked_sub(1).map(|i| bytes[i]);
            let after = bytes.get(b).copied();
            // Version numbers (10.0.19041.1) and longer dotted runs are not addresses.
            if matches!(before, Some(c) if c.is_ascii_alphanumeric() || c == b'.') || matches!(after, Some(c) if c.is_ascii_alphanumeric() || c == b'.') {
                continue;
            }
            let v = m.as_str();
            if let Some((common, note)) = ip_class(v) {
                self.add("ip", v.to_string(), offset + a as u64, common, Some(note.to_string()));
            }
        }
        if s.len() >= 12 && s.len() <= 4096 {
            let lower = s.to_ascii_lowercase();
            if COMMANDS.iter().any(|c| lower.contains(c)) && s.chars().filter(|c| *c == ' ').count() >= 1 {
                let decoded = super::windows::decode_powershell(s);
                let note = crate::forensics::findings::suspicious_command(s);
                if let Some(d) = &decoded {
                    self.add("script", d.chars().take(4000).collect(), offset, false, Some("decodificado de -EncodedCommand".into()));
                }
                self.add("command", s.trim().to_string(), offset, note.is_none(), note);
            }
        }
    }

    pub fn finish(self) -> Vec<Indicator> {
        let mut v: Vec<Indicator> = self.map.into_values().collect();
        v.sort_by(|a, b| a.common.cmp(&b.common).then(a.kind.cmp(b.kind)).then(b.count.cmp(&a.count)).then(a.value.cmp(&b.value)));
        v
    }
}

/// Printable runs (ASCII and UTF-16LE) of at least `min` characters.
pub fn strings(block: &[u8], min: usize, mut visit: impl FnMut(&str, usize)) {
    let mut start = None;
    for (i, &b) in block.iter().enumerate() {
        let ok = (0x20..0x7f).contains(&b) || b == b'\t';
        match (ok, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                if i - s >= min {
                    visit(std::str::from_utf8(&block[s..i]).unwrap_or(""), s);
                }
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        if block.len() - s >= min {
            visit(std::str::from_utf8(&block[s..]).unwrap_or(""), s);
        }
    }
    // UTF-16LE: printable byte followed by zero, both alignments.
    for align in 0..2 {
        let mut text = String::new();
        let mut at = align;
        let mut i = align;
        while i + 1 < block.len() {
            let (lo, hi) = (block[i], block[i + 1]);
            let ch = u16::from_le_bytes([lo, hi]);
            let ok = hi == 0 && ((0x20..0x7f).contains(&lo) || lo == b'\t') || (hi != 0 && (0xC0..=0x24F).contains(&ch));
            if ok {
                if text.is_empty() {
                    at = i;
                }
                text.push(char::from_u32(ch as u32).unwrap_or('?'));
            } else {
                if text.chars().count() >= min {
                    visit(&text, at);
                }
                text.clear();
            }
            i += 2;
        }
        if text.chars().count() >= min {
            visit(&text, at);
        }
    }
}

/// Scans file ranges of `src` in blocks; returns the indicators found.
pub fn scan(src: &dyn Source, ranges: &[(u64, u64)]) -> Result<(Vec<Indicator>, bool), String> {
    const BLOCK: u64 = 8 << 20;
    const OVERLAP: u64 = 4096;
    let total: u64 = ranges.iter().map(|r| r.1).sum();
    let mut done = 0u64;
    let mut col = Collector::default();
    for &(start, len) in ranges {
        let mut off = 0u64;
        while off < len {
            crate::operations::check()?;
            let n = (len - off).min(BLOCK);
            let read = (n + OVERLAP).min(len - off);
            let block = read_some(src, start + off, read as usize).map_err(|e| e.to_string())?;
            let limit = n as usize;
            strings(&block, 6, |s, at| {
                // A string that starts in the overlap belongs to the next block.
                if at < limit {
                    col.string(s, start + off + at as u64);
                }
            });
            off += n;
            done += n;
            crate::operations::report_progress("memória", "mem-scan", "Procurando endereços, domínios e comandos", (done >> 20) as usize, (total >> 20).max(1) as usize, "MiB", col.map.len());
        }
    }
    let truncated = col.truncated;
    Ok((col.finish(), truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indicators_from_ascii_and_utf16() {
        let mut data = b"xx GET http://evil.example.net/a.ps1 from 203.0.113.9:443 ver 10.0.19041.1 ok\0\0".to_vec();
        data.extend("powershell -nop -enc dwBoAG8AYQBtAGkA".encode_utf16().flat_map(|u| u.to_le_bytes()));
        data.extend(b"\0\0contato: ana@empresa.com.br\0");
        let len = data.len() as u64;
        let (found, _) = scan(&crate::forensics::io::Bytes(data), &[(0, len)]).unwrap();
        let has = |k: &str, v: &str| found.iter().any(|i| i.kind == k && i.value == v);
        assert!(has("url", "http://evil.example.net/a.ps1"));
        assert!(has("domain", "evil.example.net"));
        assert!(has("ip", "203.0.113.9:443"));
        assert!(!found.iter().any(|i| i.value.starts_with("10.0.19041")));
        assert!(has("email", "ana@empresa.com.br"));
        assert!(has("script", "whoami"));
    }
}
