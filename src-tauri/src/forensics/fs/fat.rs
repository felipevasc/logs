//! FAT12/16/32 and exFAT, read-only, with deleted entries (long names included).
//! Entry ids are the byte offset of the directory entry inside the volume.

use super::{recovery, Entry, FileSystem, FsInfo, Run, RunSource};
use crate::forensics::io::{read_some, read_vec, Shared};
use crate::forensics::util::{asciiz, u16le, u32le, u64le, utf16};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

const ROOT: u64 = u64::MAX;

#[derive(Clone)]
struct Item {
    entry: Entry,
    first: u64,
    contiguous: bool,
}

fn dos_time(date: u16, time: u16, tenths: u8) -> Option<String> {
    if date == 0 {
        return None;
    }
    let (y, m, d) = (1980 + (date >> 9) as i32, ((date >> 5) & 0xF) as u32, (date & 0x1F) as u32);
    let (hh, mm, ss) = ((time >> 11) as u32, ((time >> 5) & 0x3F) as u32, ((time & 0x1F) * 2) as u32 + tenths as u32 / 100);
    let dt = chrono::NaiveDate::from_ymd_opt(y, m, d)?.and_hms_opt(hh.min(23), mm.min(59), ss.min(59))?;
    Some(dt.format("%Y-%m-%dT%H:%M:%S").to_string())
}

/// FAT chain from `first`, bounded by the table size and loops.
fn chain(fat: &[u32], first: u64, eoc: u32, limit: usize) -> Vec<u64> {
    let mut out = Vec::new();
    let mut c = first;
    while c >= 2 && (c as usize) < fat.len() && out.len() < limit {
        out.push(c);
        let next = fat[c as usize];
        if next >= eoc || next < 2 || next as u64 == c {
            break;
        }
        c = next as u64;
    }
    out
}

fn runs_of(clusters: &[u64]) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    for (i, &c) in clusters.iter().enumerate() {
        let lcn = c - 2;
        match runs.last_mut() {
            Some(r) if r.lcn.map(|l| l + r.len) == Some(lcn) => r.len += 1,
            _ => runs.push(Run { vcn: i as u64, len: 1, lcn: Some(lcn) }),
        }
    }
    runs
}

// ------------------------------------------------------------------ FAT12/16/32

pub struct Fat {
    vol: Shared,
    kind: &'static str,
    cluster: u64,
    data_start: u64,
    root_area: Option<(u64, u64)>,
    root_cluster: u64,
    fat: Vec<u32>,
    eoc: u32,
    label: String,
    serial: u32,
    items: Mutex<HashMap<u64, Item>>,
}

impl Fat {
    pub fn open(vol: Shared) -> Result<Self, String> {
        let b = read_vec(vol.as_ref(), 0, 512).map_err(|e| e.to_string())?;
        let bps = u16le(&b, 11) as u64;
        let spc = b[13] as u64;
        let reserved = u16le(&b, 14) as u64;
        let fats = b[16] as u64;
        let roots = u16le(&b, 17) as u64;
        let total = if u16le(&b, 19) > 0 { u16le(&b, 19) as u64 } else { u32le(&b, 32) as u64 };
        let spf = if u16le(&b, 22) > 0 { u16le(&b, 22) as u64 } else { u32le(&b, 36) as u64 };
        if bps == 0 || spc == 0 || fats == 0 || spf == 0 {
            return Err("Setor de inicialização FAT inválido.".into());
        }
        let root_sectors = (roots * 32).div_ceil(bps);
        let data_sector = reserved + fats * spf + root_sectors;
        let clusters = total.saturating_sub(data_sector) / spc;
        let kind = if clusters < 4085 { "FAT12" } else if clusters < 65525 { "FAT16" } else { "FAT32" };
        let raw = read_some(vol.as_ref(), reserved * bps, (spf * bps) as usize).map_err(|e| e.to_string())?;
        let n = (clusters + 2) as usize;
        let fat: Vec<u32> = match kind {
            "FAT12" => (0..n)
                .map(|c| {
                    let o = c * 3 / 2;
                    let v = u16le(&raw, o);
                    (if c & 1 == 1 { v >> 4 } else { v & 0xFFF }) as u32
                })
                .collect(),
            "FAT16" => (0..n).map(|c| u16le(&raw, c * 2) as u32).collect(),
            _ => (0..n).map(|c| u32le(&raw, c * 4) & 0x0FFF_FFFF).collect(),
        };
        let eoc = match kind {
            "FAT12" => 0xFF7,
            "FAT16" => 0xFFF7,
            _ => 0x0FFF_FFF7,
        };
        let fat32 = kind == "FAT32";
        Ok(Fat {
            vol,
            kind,
            cluster: spc * bps,
            data_start: data_sector * bps,
            root_area: (!fat32).then_some(((reserved + fats * spf) * bps, root_sectors * bps)),
            root_cluster: if fat32 { u32le(&b, 44) as u64 } else { 0 },
            fat,
            eoc,
            label: asciiz(&b[if fat32 { 71 } else { 43 }..if fat32 { 82 } else { 54 }]),
            serial: u32le(&b, if fat32 { 67 } else { 39 }),
            items: Mutex::new(HashMap::new()),
        })
    }

    fn cluster_at(&self, c: u64) -> u64 {
        self.data_start + (c - 2) * self.cluster
    }

    /// (volume offset, bytes) of a directory's entries.
    fn dir_bytes(&self, dir: u64) -> Result<Vec<(u64, Vec<u8>)>, String> {
        let mut parts = Vec::new();
        if dir == ROOT {
            if let Some((at, len)) = self.root_area {
                parts.push((at, read_some(self.vol.as_ref(), at, len as usize).map_err(|e| e.to_string())?));
                return Ok(parts);
            }
        }
        let (first, contiguous) = if dir == ROOT {
            (self.root_cluster, false)
        } else {
            let item = self.items.lock().get(&dir).cloned().ok_or("Abra a pasta novamente.")?;
            (item.first, item.contiguous)
        };
        let clusters = if contiguous { (first..first + 1).collect() } else { chain(&self.fat, first, self.eoc, 65536) };
        for c in clusters {
            if c < 2 || c as usize >= self.fat.len() {
                break;
            }
            let at = self.cluster_at(c);
            parts.push((at, read_some(self.vol.as_ref(), at, self.cluster as usize).map_err(|e| e.to_string())?));
        }
        Ok(parts)
    }

    fn parse(&self, dir: u64, parts: &[(u64, Vec<u8>)]) -> Vec<Item> {
        let mut out = Vec::new();
        let mut lfn: Vec<(u8, String)> = Vec::new();
        'all: for (base, bytes) in parts {
            for i in 0..bytes.len() / 32 {
                let e = &bytes[i * 32..i * 32 + 32];
                let first = e[0];
                if first == 0 {
                    break 'all;
                }
                let attr = e[11];
                if attr & 0x3F == 0x0F {
                    let part: Vec<u8> = [&e[1..11], &e[14..26], &e[28..32]].concat();
                    let text: String = utf16(&part).split('\u{ffff}').next().unwrap_or("").trim_end_matches('\0').to_string();
                    lfn.push((e[0], text));
                    continue;
                }
                let deleted = first == 0xE5;
                let short = {
                    let mut name = e[..8].to_vec();
                    if deleted {
                        name[0] = b'_';
                    } else if name[0] == 0x05 {
                        name[0] = 0xE5;
                    }
                    let base_name = String::from_utf8_lossy(&name).trim_end().to_string();
                    let ext = String::from_utf8_lossy(&e[8..11]).trim_end().to_string();
                    if ext.is_empty() { base_name } else { format!("{base_name}.{ext}") }
                };
                let long = if lfn.is_empty() {
                    None
                } else {
                    let mut parts = lfn.clone();
                    parts.sort_by_key(|(seq, _)| if deleted { 0 } else { seq & 0x1F });
                    let name: String = if deleted { lfn.iter().rev().map(|(_, t)| t.as_str()).collect() } else { parts.iter().map(|(_, t)| t.as_str()).collect() };
                    (!name.is_empty()).then_some(name)
                };
                lfn.clear();
                if attr & 0x08 != 0 || short == "." || short == ".." {
                    continue;
                }
                let id = base + (i * 32) as u64;
                let first_cluster = ((u16le(e, 20) as u64) << 16 | u16le(e, 26) as u64) & if self.kind == "FAT32" { 0x0FFF_FFFF } else { 0xFFFF };
                let size = u32le(e, 28) as u64;
                let is_dir = attr & 0x10 != 0;
                let mut flags = Vec::new();
                for (bit, label) in [(0x02, "Oculto"), (0x04, "Sistema"), (0x01, "Somente leitura")] {
                    if attr & bit != 0 {
                        flags.push(label.to_string());
                    }
                }
                let recovery = if !deleted || is_dir {
                    None
                } else if size == 0 {
                    Some(recovery::EMPTY)
                } else {
                    let n = size.div_ceil(self.cluster);
                    let used = (first_cluster..first_cluster + n).filter(|&c| self.fat.get(c as usize).map(|&v| v != 0).unwrap_or(true)).count() as u64;
                    Some(if first_cluster < 2 { recovery::NAME_ONLY } else if used == 0 { recovery::ASSUMED } else if used == n { recovery::OVERWRITTEN } else { recovery::PARTIAL })
                };
                let entry = Entry {
                    id,
                    parent: dir,
                    name: long.unwrap_or(short.clone()),
                    dir: is_dir,
                    size: if is_dir { 0 } else { size },
                    deleted,
                    recovery,
                    created: dos_time(u16le(e, 16), u16le(e, 14), e[13]),
                    modified: dos_time(u16le(e, 24), u16le(e, 22), 0),
                    accessed: dos_time(u16le(e, 18), 0, 0),
                    changed: None,
                    origin: "Entrada de diretório",
                    record: Some(id),
                    flags,
                    streams: Vec::new(),
                    extra: vec![("Nome curto (8.3)".into(), short), ("Primeiro cluster".into(), first_cluster.to_string())],
                    readable: !is_dir && first_cluster >= 2 && recovery != Some(recovery::OVERWRITTEN),
                };
                out.push(Item { entry, first: first_cluster, contiguous: deleted });
            }
        }
        out
    }
}

impl FileSystem for Fat {
    fn info(&self) -> FsInfo {
        let free = self.fat.iter().skip(2).filter(|&&v| v == 0).count() as u64 * self.cluster;
        FsInfo {
            kind: self.kind.into(),
            label: if self.label == "NO NAME" { String::new() } else { self.label.clone() },
            cluster_size: self.cluster,
            total_bytes: (self.fat.len() as u64 - 2) * self.cluster,
            free_bytes: Some(free),
            details: vec![("Número de série".into(), format!("{:04X}-{:04X}", self.serial >> 16, self.serial & 0xFFFF)), ("Horários".into(), "Hora local da máquina (FAT não guarda fuso)".into())],
            entries: 0,
            deleted: 0,
            separator: '\\',
        }
    }
    fn root(&self) -> u64 {
        ROOT
    }
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String> {
        let parts = self.dir_bytes(dir)?;
        let items = self.parse(dir, &parts);
        let mut cache = self.items.lock();
        Ok(items
            .into_iter()
            .map(|i| {
                let e = i.entry.clone();
                cache.insert(e.id, i);
                e
            })
            .collect())
    }
    fn stat(&self, id: u64) -> Result<Entry, String> {
        if id == ROOT {
            return Ok(Entry { id, dir: true, name: String::new(), origin: "Raiz", ..Default::default() });
        }
        self.items.lock().get(&id).map(|i| i.entry.clone()).ok_or_else(|| "Abra a pasta novamente.".into())
    }
    fn open(&self, id: u64, _stream: &str) -> Result<Shared, String> {
        let item = self.items.lock().get(&id).cloned().ok_or("Abra a pasta novamente.")?;
        let size = item.entry.size;
        let clusters: Vec<u64> = if item.contiguous { (item.first..item.first + size.div_ceil(self.cluster)).collect() } else { chain(&self.fat, item.first, self.eoc, (size.div_ceil(self.cluster) as usize).max(1)) };
        let vol: Shared = Arc::new(crate::forensics::io::Slice::new(self.vol.clone(), self.data_start, self.vol.len().saturating_sub(self.data_start)));
        Ok(Arc::new(RunSource { volume: vol, runs: runs_of(&clusters), cluster: self.cluster, size, initialized: size }))
    }
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
        walk_tree(self, ROOT, '\\', visit)
    }
    fn path(&self, id: u64) -> String {
        path_of(&self.items.lock(), id, '\\')
    }
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String> {
        Ok(free_runs(self.fat.iter().skip(2).map(|&v| v != 0), self.data_start, self.cluster))
    }
}

fn free_runs(used: impl Iterator<Item = bool>, start: u64, cluster: u64) -> Vec<(u64, u64)> {
    let mut out: Vec<(u64, u64)> = Vec::new();
    for (i, u) in used.enumerate() {
        if u {
            continue;
        }
        let at = start + i as u64 * cluster;
        match out.last_mut() {
            Some((s, l)) if *s + *l == at => *l += cluster,
            _ => out.push((at, cluster)),
        }
    }
    out
}

fn path_of(items: &HashMap<u64, Item>, id: u64, sep: char) -> String {
    let mut parts = Vec::new();
    let mut cur = id;
    for _ in 0..128 {
        match items.get(&cur) {
            Some(i) => {
                parts.push(i.entry.name.clone());
                cur = i.entry.parent;
            }
            None => break,
        }
    }
    parts.reverse();
    parts.join(&sep.to_string())
}

fn walk_tree(fs: &dyn FileSystem, root: u64, sep: char, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
    let mut stack = vec![(root, String::new(), 0usize)];
    let mut seen = std::collections::HashSet::new();
    while let Some((dir, path, depth)) = stack.pop() {
        crate::operations::check()?;
        if depth > 64 || !seen.insert(dir) {
            continue;
        }
        let Ok(list) = fs.list(dir) else { continue };
        for e in list {
            let p = if path.is_empty() { e.name.clone() } else { format!("{path}{sep}{}", e.name) };
            if !visit(&e, &p) {
                return Ok(());
            }
            if e.dir && (!e.deleted || e.recovery.is_none()) {
                stack.push((e.id, p, depth + 1));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ exFAT

pub struct ExFat {
    vol: Shared,
    cluster: u64,
    heap: u64,
    root_cluster: u64,
    fat: Vec<u32>,
    bitmap: Vec<u8>,
    clusters: u64,
    label: String,
    serial: u32,
    items: Mutex<HashMap<u64, Item>>,
}

fn exfat_time(ts: u32, centis: u8, offset: u8) -> Option<String> {
    let date = (ts >> 16) as u16;
    let time = ts as u16;
    let local = dos_time(date, time, 0)?;
    let mut dt = chrono::NaiveDateTime::parse_from_str(&local, "%Y-%m-%dT%H:%M:%S").ok()?;
    dt += chrono::Duration::milliseconds(centis as i64 * 10);
    if offset & 0x80 != 0 {
        let q = ((offset & 0x7F) as i8) << 1 >> 1;
        dt -= chrono::Duration::minutes(q as i64 * 15);
        return Some(dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
    }
    Some(dt.format("%Y-%m-%dT%H:%M:%S%.3f").to_string())
}

impl ExFat {
    pub fn open(vol: Shared) -> Result<Self, String> {
        let b = read_vec(vol.as_ref(), 0, 512).map_err(|e| e.to_string())?;
        if &b[3..11] != b"EXFAT   " {
            return Err("Setor de inicialização exFAT inválido.".into());
        }
        let bps = 1u64 << b[108].min(12);
        let cluster = bps << b[109].min(25);
        let fat_at = u32le(&b, 80) as u64 * bps;
        let fat_len = u32le(&b, 84) as u64 * bps;
        let heap = u32le(&b, 88) as u64 * bps;
        let clusters = u32le(&b, 92) as u64;
        let raw = read_some(vol.as_ref(), fat_at, fat_len.min((clusters + 2) * 4) as usize).map_err(|e| e.to_string())?;
        let fat = (0..raw.len() / 4).map(|i| u32le(&raw, i * 4)).collect();
        let mut fs = ExFat { vol, cluster, heap, root_cluster: u32le(&b, 96) as u64, fat, bitmap: Vec::new(), clusters, label: String::new(), serial: u32le(&b, 100), items: Mutex::new(HashMap::new()) };
        // Allocation bitmap and label live in the root directory.
        let root = fs.read_chain(fs.root_cluster, false, 1 << 20);
        for i in 0..root.len() / 32 {
            let e = &root[i * 32..i * 32 + 32];
            match e[0] {
                0x81 if fs.bitmap.is_empty() => {
                    let first = u32le(e, 20) as u64;
                    let len = u64le(e, 24);
                    fs.bitmap = fs.read_chain(first, false, len.min(64 << 20) as usize);
                }
                0x83 => fs.label = utf16(&e[2..2 + (e[1] as usize).min(11) * 2]),
                0 => break,
                _ => {}
            }
        }
        Ok(fs)
    }

    fn read_chain(&self, first: u64, contiguous: bool, len: usize) -> Vec<u8> {
        let n = (len as u64).div_ceil(self.cluster).max(1) as usize;
        let clusters: Vec<u64> = if contiguous { (first..first + n as u64).collect() } else { chain(&self.fat, first, 0xFFFF_FFF7, n) };
        let mut out = Vec::with_capacity(len);
        for c in clusters {
            if c < 2 {
                break;
            }
            out.extend(read_some(self.vol.as_ref(), self.heap + (c - 2) * self.cluster, self.cluster as usize).unwrap_or_default());
        }
        out.truncate(len);
        out
    }

    fn allocated(&self, c: u64) -> bool {
        let i = c.saturating_sub(2);
        self.bitmap.get((i / 8) as usize).map(|b| b & (1 << (i % 8)) != 0).unwrap_or(true)
    }
}

impl FileSystem for ExFat {
    fn info(&self) -> FsInfo {
        let used: u64 = self.bitmap.iter().map(|b| b.count_ones() as u64).sum();
        FsInfo {
            kind: "exFAT".into(),
            label: self.label.clone(),
            cluster_size: self.cluster,
            total_bytes: self.clusters * self.cluster,
            free_bytes: (!self.bitmap.is_empty()).then(|| self.clusters.saturating_sub(used) * self.cluster),
            details: vec![("Número de série".into(), format!("{:04X}-{:04X}", self.serial >> 16, self.serial & 0xFFFF))],
            entries: 0,
            deleted: 0,
            separator: '\\',
        }
    }
    fn root(&self) -> u64 {
        ROOT
    }
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String> {
        let (first, contiguous, len) = if dir == ROOT {
            (self.root_cluster, false, 64 << 20)
        } else {
            let item = self.items.lock().get(&dir).cloned().ok_or("Abra a pasta novamente.")?;
            (item.first, item.contiguous, (item.entry.size.max(self.cluster) as usize).min(64 << 20))
        };
        let n = (len as u64).div_ceil(self.cluster).max(1);
        let clusters: Vec<u64> = if contiguous { (first..first + n).collect() } else { chain(&self.fat, first, 0xFFFF_FFF7, n as usize) };
        let mut out = Vec::new();
        let mut cache = self.items.lock();
        let mut bytes = Vec::new();
        let mut offsets = Vec::new();
        for c in clusters {
            let at = self.heap + (c.saturating_sub(2)) * self.cluster;
            let data = read_some(self.vol.as_ref(), at, self.cluster as usize).map_err(|e| e.to_string())?;
            for i in 0..data.len() / 32 {
                offsets.push(at + i as u64 * 32);
            }
            bytes.extend(data);
        }
        let mut i = 0;
        while i * 32 + 32 <= bytes.len() {
            let e = &bytes[i * 32..i * 32 + 32];
            if e[0] == 0 {
                break;
            }
            if e[0] & 0x7F != 0x05 {
                i += 1;
                continue;
            }
            let deleted = e[0] & 0x80 == 0;
            let secondary = e[1] as usize;
            let attrs = u16le(e, 4);
            let set = &bytes[i * 32..((i + 1 + secondary) * 32).min(bytes.len())];
            let stream = set.chunks(32).nth(1).filter(|s| s[0] & 0x7F == 0x40);
            let Some(stream) = stream else {
                i += 1;
                continue;
            };
            let name_len = stream[3] as usize;
            let name: String = set.chunks(32).skip(2).filter(|s| s[0] & 0x7F == 0x41).map(|s| utf16(&s[2..32])).collect::<String>().chars().take(name_len).collect();
            let first_cluster = u32le(stream, 20) as u64;
            let size = u64le(stream, 24);
            let no_chain = stream[1] & 0x2 != 0;
            let is_dir = attrs & 0x10 != 0;
            let recovery = if !deleted || is_dir {
                None
            } else if size == 0 {
                Some(recovery::EMPTY)
            } else {
                let n = size.div_ceil(self.cluster);
                let used = (first_cluster..first_cluster + n).filter(|&c| self.allocated(c)).count() as u64;
                Some(super::recovery_from_share(used, n))
            };
            let id = offsets[i];
            let entry = Entry {
                id,
                parent: dir,
                name: if name.is_empty() { format!("sem-nome-{id:x}") } else { name },
                dir: is_dir,
                size: if is_dir { 0 } else { size },
                deleted,
                recovery,
                created: exfat_time(u32le(e, 8), e[20], e[22]),
                modified: exfat_time(u32le(e, 12), e[21], e[23]),
                accessed: exfat_time(u32le(e, 16), 0, e[24]),
                changed: None,
                origin: "Entrada de diretório",
                record: Some(id),
                flags: [(0x02, "Oculto"), (0x04, "Sistema")].iter().filter(|(b, _)| attrs & b != 0).map(|(_, l)| l.to_string()).collect(),
                streams: Vec::new(),
                extra: vec![("Primeiro cluster".into(), first_cluster.to_string()), ("Alocação".into(), if no_chain { "contígua".into() } else { "cadeia FAT".into() })],
                readable: !is_dir && first_cluster >= 2 && recovery != Some(recovery::OVERWRITTEN),
            };
            cache.insert(id, Item { entry: entry.clone(), first: first_cluster, contiguous: no_chain || deleted });
            out.push(entry);
            i += 1 + secondary;
        }
        Ok(out)
    }
    fn stat(&self, id: u64) -> Result<Entry, String> {
        if id == ROOT {
            return Ok(Entry { id, dir: true, origin: "Raiz", ..Default::default() });
        }
        self.items.lock().get(&id).map(|i| i.entry.clone()).ok_or_else(|| "Abra a pasta novamente.".into())
    }
    fn open(&self, id: u64, _stream: &str) -> Result<Shared, String> {
        let item = self.items.lock().get(&id).cloned().ok_or("Abra a pasta novamente.")?;
        let size = item.entry.size;
        let n = size.div_ceil(self.cluster);
        let clusters: Vec<u64> = if item.contiguous { (item.first..item.first + n).collect() } else { chain(&self.fat, item.first, 0xFFFF_FFF7, n as usize) };
        let vol: Shared = Arc::new(crate::forensics::io::Slice::new(self.vol.clone(), self.heap, self.vol.len().saturating_sub(self.heap)));
        Ok(Arc::new(RunSource { volume: vol, runs: runs_of(&clusters), cluster: self.cluster, size, initialized: size }))
    }
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
        walk_tree(self, ROOT, '\\', visit)
    }
    fn path(&self, id: u64) -> String {
        path_of(&self.items.lock(), id, '\\')
    }
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String> {
        if self.bitmap.is_empty() {
            return Err("O mapa de alocação do exFAT não foi encontrado.".into());
        }
        Ok(free_runs((2..self.clusters + 2).map(|c| self.allocated(c)), self.heap, self.cluster))
    }
}
