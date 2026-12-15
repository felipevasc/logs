//! Small decoding helpers shared by the forensic readers. Every accessor is
//! bounds-checked and returns zero past the end, so damaged structures never panic.

pub fn u8at(b: &[u8], o: usize) -> u8 {
    b.get(o).copied().unwrap_or(0)
}
pub fn u16le(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]])).unwrap_or(0)
}
pub fn u32le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}
pub fn u64le(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap())).unwrap_or(0)
}
pub fn u16be(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|s| u16::from_be_bytes([s[0], s[1]])).unwrap_or(0)
}
pub fn u32be(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]])).unwrap_or(0)
}
pub fn u64be(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map(|s| u64::from_be_bytes(s.try_into().unwrap())).unwrap_or(0)
}

/// Little-endian unsigned integer of 1..=8 bytes (NTFS data runs, USN).
pub fn uint_le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | x as u64)
}
/// Signed little-endian integer of 1..=8 bytes.
pub fn int_le(b: &[u8]) -> i64 {
    if b.is_empty() {
        return 0;
    }
    let v = uint_le(b);
    let bits = b.len() * 8;
    if bits >= 64 {
        v as i64
    } else if v & (1u64 << (bits - 1)) != 0 {
        (v | (!0u64 << bits)) as i64
    } else {
        v as i64
    }
}

/// UTF-16LE text up to the first NUL.
pub fn utf16z(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}
/// UTF-16LE text of exactly `b.len() / 2` units (NUL kept out).
pub fn utf16(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()
}
/// Latin-1/ASCII text up to the first NUL, trimmed.
pub fn asciiz(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    b[..end].iter().map(|&c| c as char).collect::<String>().trim().to_string()
}

/// Windows FILETIME (100 ns since 1601) as Unix milliseconds; `None` when zero or absurd.
pub fn filetime_ms(t: u64) -> Option<i64> {
    if t == 0 || t == u64::MAX {
        return None;
    }
    let ms = (t / 10_000) as i64 - 11_644_473_600_000;
    // 1970..2200: anything else is noise in a damaged or unrelated structure.
    (0..7_258_118_400_000).contains(&ms).then_some(ms)
}
/// FILETIME keeping the 100 ns precision, as ISO-8601 UTC with 7 decimals.
pub fn filetime_iso(t: u64) -> Option<String> {
    let ms = filetime_ms(t)?;
    let secs = ms.div_euclid(1000);
    let frac = t % 10_000_000;
    let dt = chrono::DateTime::from_timestamp(secs, 0)?;
    Some(format!("{}.{:07}Z", dt.format("%Y-%m-%dT%H:%M:%S"), frac))
}
pub fn unix_ms_iso(ms: i64) -> Option<String> {
    let dt = chrono::DateTime::from_timestamp_millis(ms)?;
    Some(dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
}
pub fn unix_iso(secs: i64) -> Option<String> {
    if secs <= 0 {
        return None;
    }
    unix_ms_iso(secs.checked_mul(1000)?)
}

/// GUID in its usual text form from the mixed-endian on-disk layout.
pub fn guid(b: &[u8]) -> String {
    if b.len() < 16 {
        return String::new();
    }
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32le(b, 0),
        u16le(b, 4),
        u16le(b, 6),
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Component of a path that is safe to create on Windows and Unix.
pub fn safe_component(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if (c as u32) < 32 => '_',
            c => c,
        })
        .collect();
    while out.ends_with('.') || out.ends_with(' ') {
        out.pop();
        out.push('_');
    }
    if out.is_empty() || out == "." || out == ".." {
        out = "_".into();
    }
    let upper = out.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("");
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9" | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9") {
        out.insert(0, '_');
    }
    if out.chars().count() > 180 {
        out = out.chars().take(180).collect();
    }
    out
}

/// ROT13, used by UserAssist value names.
pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_names() {
        assert_eq!(int_le(&[0xff]), -1);
        assert_eq!(int_le(&[0x00, 0x80]), -32768);
        assert_eq!(uint_le(&[0x34, 0x12]), 0x1234);
        assert_eq!(u32le(&[1, 2], 0), 0, "short buffers read as zero");
        assert_eq!(safe_component("a:b*c."), "a_b_c_");
        assert_eq!(safe_component("CON.txt"), "_CON.txt");
        assert_eq!(rot13("HRZR_EHACNGU"), "UEME_RUNPATH");
        assert_eq!(filetime_iso(132_000_000_000_000_001).as_deref(), Some("2019-04-17T18:40:00.0000001Z"));
        assert_eq!(guid(&[0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b]), "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
    }
}
