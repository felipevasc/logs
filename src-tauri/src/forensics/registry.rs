//! Windows registry hives (regf), read-only: keys, values, big data, and keys
//! still present in unallocated cells after being deleted.

use super::util::{u16le, u32le, u64le, utf16};

pub struct Hive {
    data: Vec<u8>,
    root: usize,
    pub dirty: bool,
    pub name: String,
    pub written: u64,
}

#[derive(Clone, Copy)]
pub struct Key<'a> {
    hive: &'a Hive,
    at: usize,
}

pub struct Value {
    pub name: String,
    pub kind: u32,
    pub data: Vec<u8>,
}

impl Hive {
    pub fn parse(data: Vec<u8>) -> Result<Hive, String> {
        if data.len() < 8192 || !data.starts_with(b"regf") {
            return Err("Não é uma colmeia do registro.".into());
        }
        let dirty = u32le(&data, 4) != u32le(&data, 8);
        let root = u32le(&data, 36) as usize;
        let name = utf16(&data[48..112]);
        let written = u64le(&data, 12);
        let hive = Hive { data, root, dirty, name, written };
        if hive.cell(root).map(|c| c.starts_with(b"nk")) != Some(true) {
            return Err("Chave raiz da colmeia ausente.".into());
        }
        Ok(hive)
    }

    /// Data of the cell at a hive offset (relative to the first hbin).
    fn cell(&self, off: usize) -> Option<&[u8]> {
        let abs = 4096usize.checked_add(off)?;
        let size = u32le(&self.data, abs) as i32;
        let len = size.unsigned_abs() as usize;
        if len < 4 || abs + len > self.data.len() {
            return None;
        }
        Some(&self.data[abs + 4..abs + len])
    }

    pub fn root(&self) -> Key<'_> {
        Key { hive: self, at: self.root }
    }

    /// Key by path relative to the root (`\` separated, case-insensitive).
    pub fn key(&self, path: &str) -> Option<Key<'_>> {
        let mut k = self.root();
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            k = k.subkey(part)?;
        }
        Some(k)
    }

    /// Keys found in unallocated cells: (name, last written, value names, parent name).
    pub fn deleted_keys(&self) -> Vec<(String, u64, Vec<String>, String)> {
        let mut out = Vec::new();
        let mut p = 4096;
        while p + 32 <= self.data.len() && out.len() < 10_000 {
            if &self.data[p..p + 4] != b"hbin" {
                p += 4096;
                continue;
            }
            let bin_size = (u32le(&self.data, p + 8) as usize).max(4096);
            let end = (p + bin_size).min(self.data.len());
            let mut c = p + 32;
            while c + 8 <= end {
                let size = u32le(&self.data, c) as i32;
                let len = size.unsigned_abs() as usize;
                if len < 8 || len % 8 != 0 {
                    break;
                }
                if size > 0 && &self.data[c + 4..c + 6] == b"nk" && len >= 80 {
                    let k = Key { hive: self, at: c - 4096 };
                    let name = k.name();
                    if !name.is_empty() && name.chars().all(|ch| !ch.is_control()) {
                        // Name and data: a deleted Run entry still shows what it started.
                        let values = k
                            .values()
                            .into_iter()
                            .take(32)
                            .map(|v| {
                                let data: String = v.text().chars().take(300).collect();
                                if data.is_empty() { v.name } else { format!("{} = {data}", v.name) }
                            })
                            .collect();
                        let parent = self.cell(u32le(&self.data, c + 4 + 16) as usize).filter(|c| c.starts_with(b"nk")).map(|_| Key { hive: self, at: u32le(&self.data, c + 4 + 16) as usize }.name()).unwrap_or_default();
                        out.push((name, k.last_written(), values, parent));
                    }
                }
                c += len;
            }
            p = end;
        }
        out
    }
}

impl<'a> Key<'a> {
    fn nk(&self) -> &'a [u8] {
        self.hive.cell(self.at).unwrap_or(&[])
    }
    pub fn name(&self) -> String {
        let nk = self.nk();
        let len = u16le(nk, 72) as usize;
        let raw = nk.get(76..76 + len).unwrap_or(&[]);
        if u16le(nk, 2) & 0x20 != 0 {
            raw.iter().map(|&b| b as char).collect()
        } else {
            utf16(raw)
        }
    }
    pub fn last_written(&self) -> u64 {
        u64le(self.nk(), 4)
    }
    pub fn subkeys(&self) -> Vec<Key<'a>> {
        let nk = self.nk();
        let mut out = Vec::new();
        if u32le(nk, 20) > 0 {
            self.list(u32le(nk, 28) as usize, &mut out, 0);
        }
        out
    }
    fn list(&self, off: usize, out: &mut Vec<Key<'a>>, depth: u32) {
        let Some(c) = self.hive.cell(off) else { return };
        if depth > 4 || c.len() < 4 {
            return;
        }
        let count = u16le(c, 2) as usize;
        match &c[..2] {
            b"lf" | b"lh" => (0..count).for_each(|i| out.push(Key { hive: self.hive, at: u32le(c, 4 + i * 8) as usize })),
            b"li" => (0..count).for_each(|i| out.push(Key { hive: self.hive, at: u32le(c, 4 + i * 4) as usize })),
            b"ri" => (0..count).for_each(|i| self.list(u32le(c, 4 + i * 4) as usize, out, depth + 1)),
            _ => {}
        }
        out.retain(|k| k.nk().starts_with(b"nk"));
    }
    pub fn subkey(&self, name: &str) -> Option<Key<'a>> {
        self.subkeys().into_iter().find(|k| k.name().eq_ignore_ascii_case(name))
    }
    pub fn path_from(&self, rel: &str) -> Option<Key<'a>> {
        let mut k = *self;
        for part in rel.split('\\').filter(|p| !p.is_empty()) {
            k = k.subkey(part)?;
        }
        Some(k)
    }
    pub fn values(&self) -> Vec<Value> {
        let nk = self.nk();
        let count = u32le(nk, 36) as usize;
        let Some(list) = self.hive.cell(u32le(nk, 40) as usize) else { return Vec::new() };
        (0..count.min(list.len() / 4)).filter_map(|i| self.value_at(u32le(list, i * 4) as usize)).collect()
    }
    fn value_at(&self, off: usize) -> Option<Value> {
        let vk = self.hive.cell(off)?;
        if !vk.starts_with(b"vk") {
            return None;
        }
        let nlen = u16le(vk, 2) as usize;
        let raw_name = vk.get(20..20 + nlen)?;
        let name = if u16le(vk, 16) & 1 != 0 { raw_name.iter().map(|&b| b as char).collect() } else { utf16(raw_name) };
        let size = u32le(vk, 4);
        let kind = u32le(vk, 12);
        let data = if size & 0x8000_0000 != 0 {
            vk[8..8 + ((size & 0x7fff_ffff) as usize).min(4)].to_vec()
        } else {
            let size = size as usize;
            let cell = self.hive.cell(u32le(vk, 8) as usize).unwrap_or(&[]);
            if size > 16344 && cell.starts_with(b"db") {
                let segments = u16le(cell, 2) as usize;
                let list = self.hive.cell(u32le(cell, 4) as usize).unwrap_or(&[]);
                let mut d = Vec::with_capacity(size.min(segments * 16344));
                for i in 0..segments {
                    let seg = self.hive.cell(u32le(list, i * 4) as usize).unwrap_or(&[]);
                    d.extend_from_slice(&seg[..seg.len().min(16344)]);
                }
                d.truncate(size);
                d
            } else {
                cell[..size.min(cell.len())].to_vec()
            }
        };
        Some(Value { name, kind, data })
    }
    pub fn value(&self, name: &str) -> Option<Value> {
        self.values().into_iter().find(|v| v.name.eq_ignore_ascii_case(name))
    }
    pub fn string(&self, name: &str) -> Option<String> {
        self.value(name).map(|v| v.text()).filter(|s| !s.is_empty())
    }
    pub fn dword(&self, name: &str) -> Option<u32> {
        self.value(name).filter(|v| v.data.len() >= 4).map(|v| u32le(&v.data, 0))
    }
}

impl Value {
    pub fn text(&self) -> String {
        match self.kind {
            1 | 2 | 6 => utf16(&self.data).trim_end_matches('\0').to_string(),
            7 => utf16(&self.data).split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | "),
            4 if self.data.len() >= 4 => u32le(&self.data, 0).to_string(),
            11 if self.data.len() >= 8 => u64le(&self.data, 0).to_string(),
            _ => {
                // Binary values written as UTF-16 text by many applications.
                if self.data.len() >= 4 && self.data.len() % 2 == 0 && self.data[1] == 0 && self.data[0].is_ascii_graphic() {
                    utf16(&self.data).trim_end_matches('\0').to_string()
                } else {
                    super::util::hex(&self.data[..self.data.len().min(64)])
                }
            }
        }
    }
}
