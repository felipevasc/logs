//! ext2/ext3/ext4, read-only: extents and block maps, inline data, names of deleted
//! entries kept in directory slack, and deleted inodes with their deletion time.

use super::{allocated_share, free_from_bitmap, recovery, recovery_from_share, Entry, FileSystem, FsInfo, Run, RunSource};
use crate::forensics::io::{read_some, read_vec, Bytes, Shared};
use crate::forensics::util::{asciiz, guid, u16le, u32le, unix_iso};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::Arc;

const ROOT: u64 = 2;
/// Virtual folder listing deleted inodes (no name left).
pub const DELETED_INODES: u64 = 1 << 62;
const SYNTHETIC: u64 = 1 << 61;

#[derive(Clone, Copy)]
struct Group {
    block_bitmap: u64,
    inode_table: u64,
    flags: u16,
}

#[derive(Clone)]
pub struct Inode {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub atime: u32,
    pub ctime: u32,
    pub mtime: u32,
    pub dtime: u32,
    pub crtime: u32,
    pub links: u16,
    pub flags: u32,
    pub block: [u8; 60],
}

impl Default for Inode {
    fn default() -> Self {
        Inode { mode: 0, uid: 0, gid: 0, size: 0, atime: 0, ctime: 0, mtime: 0, dtime: 0, crtime: 0, links: 0, flags: 0, block: [0; 60] }
    }
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    fn deleted(&self) -> bool {
        self.links == 0 || self.dtime != 0
    }
}

pub struct Ext {
    vol: Shared,
    block: u64,
    blocks: u64,
    inodes: u64,
    ipg: u64,
    bpg: u64,
    inode_size: u64,
    first_data_block: u64,
    groups: Vec<Group>,
    kind: String,
    label: String,
    details: Vec<(String, String)>,
    free_blocks: u64,
    /// id → (parent, name) learned while listing, for paths.
    names: Mutex<HashMap<u64, (u64, String)>>,
    synthetic: Mutex<HashMap<u64, Entry>>,
    next: Mutex<u64>,
}

impl Ext {
    pub fn open(vol: Shared) -> Result<Self, String> {
        let sb = read_vec(vol.as_ref(), 1024, 1024).map_err(|e| e.to_string())?;
        if u16le(&sb, 56) != 0xEF53 {
            return Err("Superbloco ext inválido.".into());
        }
        let block = 1024u64 << u32le(&sb, 24).min(6);
        let incompat = u32le(&sb, 96);
        let bit64 = incompat & 0x80 != 0;
        let blocks = u32le(&sb, 4) as u64 | if bit64 { (u32le(&sb, 336) as u64) << 32 } else { 0 };
        let inodes = u32le(&sb, 0) as u64;
        let ipg = u32le(&sb, 40) as u64;
        let bpg = u32le(&sb, 32) as u64;
        let inode_size = if u32le(&sb, 76) >= 1 { u16le(&sb, 88) as u64 } else { 128 };
        let first_data_block = u32le(&sb, 20) as u64;
        if ipg == 0 || bpg == 0 || inode_size < 128 {
            return Err("Geometria ext inválida.".into());
        }
        let count = blocks.saturating_sub(first_data_block).div_ceil(bpg) as usize;
        let desc = if bit64 { (u16le(&sb, 254) as u64).max(32) } else { 32 };
        let table = read_some(vol.as_ref(), (first_data_block + 1) * block, (count as u64 * desc) as usize).map_err(|e| e.to_string())?;
        let groups = (0..count)
            .map(|i| {
                let d = &table[(i as u64 * desc) as usize..];
                let hi = |o: usize| if bit64 && desc >= 64 { (u32le(d, o) as u64) << 32 } else { 0 };
                Group { block_bitmap: u32le(d, 0) as u64 | hi(0x20), inode_table: u32le(d, 8) as u64 | hi(0x28), flags: u16le(d, 18) }
            })
            .collect();
        let compat = u32le(&sb, 92);
        let kind = if incompat & (0x40 | 0x80 | 0x200) != 0 { "ext4" } else if compat & 0x4 != 0 { "ext3" } else { "ext2" };
        let mut details = vec![("UUID".into(), guid(&sb[104..120])), ("Inodes".into(), inodes.to_string()), ("Tamanho do inode".into(), format!("{inode_size} bytes"))];
        let last = asciiz(&sb[136..200]);
        if !last.is_empty() {
            details.push(("Último ponto de montagem".into(), last));
        }
        for (label, at) in [("Criado em", 264), ("Última montagem", 44), ("Última gravação", 48)] {
            if let Some(t) = unix_iso(u32le(&sb, at) as i64) {
                details.push((label.into(), t));
            }
        }
        if incompat & 0x4 != 0 {
            details.push(("Diário".into(), "Com transações não aplicadas (desligamento abrupto)".into()));
        }
        if incompat & 0x10 != 0 {
            details.push(("Aviso".into(), "meta_bg: descritores de grupo distribuídos podem não ser lidos".into()));
        }
        let free_blocks = u32le(&sb, 12) as u64 | if bit64 { (u32le(&sb, 344) as u64) << 32 } else { 0 };
        Ok(Ext {
            vol,
            block,
            blocks,
            inodes,
            ipg,
            bpg,
            inode_size,
            first_data_block,
            groups,
            kind: kind.into(),
            label: asciiz(&sb[120..136]),
            details,
            free_blocks,
            names: Mutex::new(HashMap::new()),
            synthetic: Mutex::new(HashMap::new()),
            next: Mutex::new(0),
        })
    }

    pub fn inode(&self, n: u64) -> Result<Inode, String> {
        if n == 0 || n > self.inodes {
            return Err(format!("Inode {n} inexistente."));
        }
        let g = ((n - 1) / self.ipg) as usize;
        let i = (n - 1) % self.ipg;
        let group = self.groups.get(g).ok_or("Grupo de blocos inexistente.")?;
        let b = read_vec(self.vol.as_ref(), group.inode_table * self.block + i * self.inode_size, self.inode_size as usize).map_err(|e| e.to_string())?;
        let mut block = [0u8; 60];
        block.copy_from_slice(&b[40..100]);
        let extra = if b.len() > 130 { u16le(&b, 128) as usize } else { 0 };
        Ok(Inode {
            mode: u16le(&b, 0),
            uid: u16le(&b, 2) as u32 | (u16le(&b, 120) as u32) << 16,
            gid: u16le(&b, 24) as u32 | (u16le(&b, 122) as u32) << 16,
            size: u32le(&b, 4) as u64 | (u32le(&b, 108) as u64) << 32,
            atime: u32le(&b, 8),
            ctime: u32le(&b, 12),
            mtime: u32le(&b, 16),
            dtime: u32le(&b, 20),
            crtime: if extra >= 24 { u32le(&b, 144) } else { 0 },
            links: u16le(&b, 26),
            flags: u32le(&b, 32),
            block,
        })
    }

    /// Logical → physical block runs of an inode.
    fn runs(&self, ino: &Inode) -> Vec<Run> {
        let mut runs = Vec::new();
        if ino.flags & 0x80000 != 0 {
            self.extents(&ino.block, &mut runs, 0);
        } else if ino.flags & 0x1000_0000 == 0 {
            let ptr = |i: usize| u32le(&ino.block, i * 4) as u64;
            let mut logical = 0u64;
            for i in 0..12 {
                push_block(&mut runs, logical, ptr(i));
                logical += 1;
            }
            let per = self.block / 4;
            for (level, i) in [(1, 12), (2, 13), (3, 14)] {
                self.indirect(ptr(i), level, &mut logical, per, &mut runs);
            }
        }
        let max = ino.size.div_ceil(self.block);
        runs.retain(|r| r.vcn < max);
        if let Some(last) = runs.last_mut() {
            if last.vcn + last.len > max {
                last.len = max - last.vcn;
            }
        }
        runs
    }

    fn indirect(&self, block: u64, level: u32, logical: &mut u64, per: u64, runs: &mut Vec<Run>) {
        let span = per.pow(level - 1);
        if block == 0 || block >= self.blocks {
            *logical += span * per;
            return;
        }
        let Ok(b) = read_vec(self.vol.as_ref(), block * self.block, self.block as usize) else {
            *logical += span * per;
            return;
        };
        for i in 0..per as usize {
            let p = u32le(&b, i * 4) as u64;
            if level == 1 {
                push_block(runs, *logical, p);
                *logical += 1;
            } else {
                self.indirect(p, level - 1, logical, per, runs);
            }
        }
    }

    fn extents(&self, node: &[u8], runs: &mut Vec<Run>, depth: u32) {
        if u16le(node, 0) != 0xF30A || depth > 8 {
            return;
        }
        let entries = u16le(node, 2) as usize;
        let level = u16le(node, 6);
        for i in 0..entries {
            let e = &node[12 + i * 12..];
            if e.len() < 12 {
                break;
            }
            if level == 0 {
                let logical = u32le(e, 0) as u64;
                let mut len = u16le(e, 4) as u64;
                let start = (u16le(e, 6) as u64) << 32 | u32le(e, 8) as u64;
                let unwritten = len > 32768;
                if unwritten {
                    len -= 32768;
                }
                runs.push(Run { vcn: logical, len, lcn: if unwritten { None } else { Some(start) } });
            } else {
                let leaf = (u16le(e, 8) as u64) << 32 | u32le(e, 4) as u64;
                if let Ok(b) = read_vec(self.vol.as_ref(), leaf * self.block, self.block as usize) {
                    self.extents(&b, runs, depth + 1);
                }
            }
        }
        runs.sort_by_key(|r| r.vcn);
    }

    fn content(&self, ino: &Inode) -> Shared {
        if ino.flags & 0x1000_0000 != 0 || (ino.mode & 0xF000 == 0xA000 && ino.size < 60 && ino.flags & 0x80000 == 0) {
            return Arc::new(Bytes(ino.block[..(ino.size as usize).min(60)].to_vec()));
        }
        Arc::new(RunSource { volume: self.vol.clone(), runs: self.runs(ino), cluster: self.block, size: ino.size, initialized: ino.size })
    }

    fn entry(&self, id: u64, parent: u64, name: String, ino: &Inode, deleted_name: bool) -> Entry {
        let deleted = deleted_name || ino.deleted();
        let dir = ino.is_dir();
        let runs = if deleted && !dir { self.runs(ino) } else { Vec::new() };
        let recovery = if !deleted || dir {
            None
        } else if ino.size == 0 {
            Some(recovery::EMPTY)
        } else if ino.flags & 0x1000_0000 != 0 {
            Some(recovery::RESIDENT)
        } else if runs.is_empty() {
            Some(recovery::NAME_ONLY)
        } else {
            let (used, total) = self.bitmap_share(&runs);
            Some(recovery_from_share(used, total))
        };
        let mut extra = vec![("Inode".into(), (id & !SYNTHETIC).to_string()), ("Dono (uid:gid)".into(), format!("{}:{}", ino.uid, ino.gid)), ("Permissões".into(), format!("{:o}", ino.mode & 0o7777))];
        if let Some(t) = unix_iso(ino.dtime as i64) {
            extra.push(("Apagado em".into(), t));
        }
        let mut flags = Vec::new();
        match ino.mode & 0xF000 {
            0xA000 => flags.push("Link simbólico".into()),
            0x2000 | 0x6000 => flags.push("Dispositivo".into()),
            0x1000 => flags.push("FIFO".into()),
            0xC000 => flags.push("Socket".into()),
            _ => {}
        }
        if ino.mode & 0o4000 != 0 {
            flags.push("SUID".into());
        }
        Entry {
            id,
            parent,
            name,
            dir,
            size: if dir { 0 } else { ino.size },
            deleted,
            recovery,
            created: unix_iso(ino.crtime as i64),
            modified: unix_iso(ino.mtime as i64),
            accessed: unix_iso(ino.atime as i64),
            changed: unix_iso(ino.ctime as i64),
            origin: if deleted_name { "Entrada de diretório apagada" } else { "Inode" },
            record: Some(id & !SYNTHETIC),
            flags,
            streams: Vec::new(),
            extra,
            readable: !dir && (!deleted || matches!(recovery, Some(recovery::INTACT) | Some(recovery::PARTIAL) | Some(recovery::RESIDENT))),
        }
    }

    fn bitmap_share(&self, runs: &[Run]) -> (u64, u64) {
        let (mut used, mut total) = (0, 0);
        for r in runs {
            let Some(lcn) = r.lcn else { continue };
            let g = ((lcn.saturating_sub(self.first_data_block)) / self.bpg) as usize;
            let Some(group) = self.groups.get(g) else { continue };
            if group.flags & 0x2 != 0 {
                total += r.len;
                continue;
            }
            let Ok(bitmap) = read_vec(self.vol.as_ref(), group.block_bitmap * self.block, self.block as usize) else { continue };
            let rel = Run { vcn: 0, len: r.len, lcn: Some(lcn - self.first_data_block - g as u64 * self.bpg) };
            let (u, t) = allocated_share(&[rel], &bitmap);
            used += u;
            total += t;
        }
        (used, total)
    }

    fn parse_dir(&self, indexed: bool, data: &[u8]) -> Vec<(u64, String, u8, bool)> {
        let mut out = Vec::new();
        for block in data.chunks(self.block as usize) {
            let mut p = 0;
            while p + 8 <= block.len() {
                let ino = u32le(block, p) as u64;
                let rec_len = u16le(block, p + 4) as usize;
                let name_len = block[p + 6] as usize;
                if rec_len < 8 || p + rec_len > block.len() {
                    break;
                }
                let name = String::from_utf8_lossy(&block[p + 8..(p + 8 + name_len).min(block.len())]).into_owned();
                let dotdot = name == "..";
                if ino != 0 && name_len > 0 && name != "." && !dotdot {
                    out.push((ino, name, block[p + 7], false));
                } else if ino == 0 && name_len > 0 && p == 0 && valid_name(&name) {
                    // First entry of a block deleted: the name stays with inode 0.
                    out.push((0, name, block[p + 7], true));
                }
                // Deleted entries hide in the slack after the live entry's name
                // (hashed directories keep their tree there instead).
                let used = (8 + name_len).div_ceil(4) * 4;
                let mut q = if indexed && (ino == 0 || dotdot) { p + rec_len } else { p + used };
                while q + 12 <= p + rec_len {
                    let dino = u32le(block, q) as u64;
                    let dlen = u16le(block, q + 4) as usize;
                    let dname_len = block[q + 6] as usize;
                    if dino != 0 && dino <= self.inodes && dlen >= 12 && dlen % 4 == 0 && dname_len > 0 && q + 8 + dname_len <= p + rec_len && block[q + 7] <= 7 {
                        let dname = String::from_utf8_lossy(&block[q + 8..q + 8 + dname_len]).into_owned();
                        if valid_name(&dname) && dname != "." && dname != ".." {
                            out.push((dino, dname, block[q + 7], true));
                            q += (8 + dname_len).div_ceil(4) * 4;
                            continue;
                        }
                    }
                    q += 4;
                }
                p += rec_len;
            }
        }
        out
    }

    fn synthetic(&self, mut e: Entry) -> Entry {
        let mut n = self.next.lock();
        *n += 1;
        e.id = SYNTHETIC | *n;
        self.synthetic.lock().insert(e.id, e.clone());
        e
    }

    fn deleted_inodes(&self) -> Vec<Entry> {
        let mut out = Vec::new();
        for (g, group) in self.groups.iter().enumerate() {
            if crate::operations::check().is_err() || out.len() >= 100_000 {
                break;
            }
            if group.flags & 0x1 != 0 {
                continue; // INODE_UNINIT
            }
            let table = read_some(self.vol.as_ref(), group.inode_table * self.block, (self.ipg * self.inode_size) as usize).unwrap_or_default();
            for i in 0..self.ipg as usize {
                let b = &table[(i * self.inode_size as usize).min(table.len())..];
                if b.len() < 128 {
                    break;
                }
                let (mode, dtime, links) = (u16le(b, 0), u32le(b, 20), u16le(b, 26));
                if mode != 0 && dtime != 0 && links == 0 {
                    let n = g as u64 * self.ipg + i as u64 + 1;
                    if let Ok(ino) = self.inode(n) {
                        let mut e = self.entry(n, DELETED_INODES, format!("inode-{n}"), &ino, true);
                        e.origin = "Inode apagado";
                        out.push(e);
                    }
                }
            }
        }
        out
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && !s.contains('\u{fffd}') && !s.contains('/') && s.chars().all(|c| !c.is_control())
}

fn push_block(runs: &mut Vec<Run>, logical: u64, physical: u64) {
    if physical == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        if last.vcn + last.len == logical && last.lcn.map(|l| l + last.len) == Some(physical) {
            last.len += 1;
            return;
        }
    }
    runs.push(Run { vcn: logical, len: 1, lcn: Some(physical) });
}

impl FileSystem for Ext {
    fn info(&self) -> FsInfo {
        FsInfo {
            kind: self.kind.clone(),
            label: self.label.clone(),
            cluster_size: self.block,
            total_bytes: self.blocks * self.block,
            free_bytes: Some(self.free_blocks * self.block),
            details: self.details.clone(),
            entries: self.inodes,
            deleted: 0,
            separator: '/',
        }
    }
    fn root(&self) -> u64 {
        ROOT
    }
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String> {
        if dir == DELETED_INODES {
            return Ok(self.deleted_inodes());
        }
        let (inode_no, deleted_dir) = if dir & SYNTHETIC != 0 {
            let e = self.synthetic.lock().get(&dir).cloned().ok_or("Abra a pasta novamente.")?;
            (e.record.unwrap_or(0), true)
        } else {
            (dir, false)
        };
        let ino = self.inode(inode_no)?;
        if !ino.is_dir() {
            return Err("Não é uma pasta.".into());
        }
        let data = read_some(self.content(&ino).as_ref(), 0, ino.size.min(64 << 20) as usize).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for (child, name, ftype, deleted_name) in self.parse_dir(ino.flags & 0x1000 != 0, &data) {
            let e = match (child, self.inode(child)) {
                (0, _) | (_, Err(_)) => self.synthetic(Entry { parent: dir, name: name.clone(), dir: ftype == 2, deleted: true, recovery: Some(recovery::NAME_ONLY), origin: "Entrada de diretório apagada", flags: vec!["Só o nome sobreviveu".into()], ..Default::default() }),
                (n, Ok(ino)) if deleted_name && !ino.deleted() => {
                    // The inode was reused by another file: only the name is ours.
                    let mut e = self.entry(n, dir, name.clone(), &Inode { mode: ino.mode, ..Default::default() }, true);
                    e.recovery = Some(recovery::NAME_ONLY);
                    e.flags.push(format!("Inode {n} reutilizado por outro arquivo"));
                    e.readable = false;
                    self.synthetic(e)
                }
                (n, Ok(ino)) => {
                    let e = self.entry(n, dir, name.clone(), &ino, deleted_name || deleted_dir);
                    if deleted_name { self.synthetic(e) } else { e }
                }
            };
            self.names.lock().insert(e.id, (dir, e.name.clone()));
            out.push(e);
        }
        if dir == ROOT {
            out.push(Entry { id: DELETED_INODES, parent: ROOT, name: "$Inodes apagados".into(), dir: true, origin: "Virtual", flags: vec!["Inodes marcados como apagados, mesmo sem nome".into()], ..Default::default() });
        }
        Ok(out)
    }
    fn stat(&self, id: u64) -> Result<Entry, String> {
        if id & SYNTHETIC != 0 {
            return self.synthetic.lock().get(&id).cloned().ok_or_else(|| "Abra a pasta novamente.".into());
        }
        if id == DELETED_INODES {
            return Ok(Entry { id, parent: ROOT, name: "$Inodes apagados".into(), dir: true, origin: "Virtual", ..Default::default() });
        }
        let ino = self.inode(id)?;
        let (parent, name) = self.names.lock().get(&id).cloned().unwrap_or((ROOT, format!("inode-{id}")));
        let mut e = self.entry(id, parent, name, &ino, false);
        if ino.mode & 0xF000 == 0xA000 {
            let target = read_some(self.content(&ino).as_ref(), 0, 4096).unwrap_or_default();
            e.extra.push(("Destino do link".into(), String::from_utf8_lossy(&target).into_owned()));
        }
        Ok(e)
    }
    fn open(&self, id: u64, _stream: &str) -> Result<Shared, String> {
        let n = if id & SYNTHETIC != 0 {
            let e = self.synthetic.lock().get(&id).cloned().ok_or("Abra a pasta novamente.")?;
            if !e.readable {
                return Err("O conteúdo deste item apagado não pode mais ser lido.".into());
            }
            e.record.ok_or("Sem inode.")?
        } else {
            id
        };
        let ino = self.inode(n)?;
        Ok(self.content(&ino))
    }
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
        let mut stack = vec![(ROOT, String::new(), 0usize)];
        let mut seen = std::collections::HashSet::new();
        while let Some((dir, path, depth)) = stack.pop() {
            crate::operations::check()?;
            if depth > 64 || !seen.insert(dir) {
                continue;
            }
            let Ok(list) = self.list(dir) else { continue };
            for e in list {
                if e.id == DELETED_INODES {
                    continue;
                }
                let p = if path.is_empty() { e.name.clone() } else { format!("{path}/{}", e.name) };
                if !visit(&e, &p) {
                    return Ok(());
                }
                if e.dir && !e.deleted {
                    stack.push((e.id, p, depth + 1));
                }
            }
        }
        Ok(())
    }
    fn path(&self, id: u64) -> String {
        let names = self.names.lock();
        let mut parts = Vec::new();
        let mut cur = id;
        for _ in 0..128 {
            if cur == ROOT {
                break;
            }
            match names.get(&cur) {
                Some((parent, name)) => {
                    parts.push(name.clone());
                    cur = *parent;
                }
                None => {
                    if cur == DELETED_INODES {
                        parts.push("$Inodes apagados".into());
                    } else {
                        parts.push(format!("inode-{}", cur & !SYNTHETIC));
                    }
                    break;
                }
            }
        }
        parts.reverse();
        parts.join("/")
    }
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String> {
        let mut out = Vec::new();
        for (g, group) in self.groups.iter().enumerate() {
            crate::operations::check()?;
            let first = self.first_data_block + g as u64 * self.bpg;
            let count = self.bpg.min(self.blocks.saturating_sub(first));
            if group.flags & 0x2 != 0 {
                out.push((first * self.block, count * self.block));
                continue;
            }
            let Ok(bitmap) = read_vec(self.vol.as_ref(), group.block_bitmap * self.block, self.block as usize) else { continue };
            out.extend(free_from_bitmap(&bitmap, count, self.block, first * self.block));
        }
        // Merge neighbours across groups.
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (s, l) in out {
            match merged.last_mut() {
                Some((ms, ml)) if *ms + *ml == s => *ml += l,
                _ => merged.push((s, l)),
            }
        }
        Ok(merged)
    }
}
