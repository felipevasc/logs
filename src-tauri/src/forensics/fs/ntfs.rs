//! NTFS, read-only, from the raw MFT: every record (in use or deleted), attribute
//! lists, alternate streams, sparse and LZNT1-compressed data, `$I30` index slack,
//! and a recovery estimate for deleted files from the cluster bitmap.

use super::{allocated_share, free_from_bitmap, lznt1, recovery, recovery_from_share, Entry, FileSystem, FsInfo, Run, RunSource, Stream};
use crate::forensics::io::{read_some, read_vec, BlockDevice, Blocks, Bytes, Shared};
use crate::forensics::util::{filetime_iso, filetime_ms, u16le, u32le, u64le, u8at, utf16};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::Arc;

pub const ROOT: u64 = 5;
/// Virtual folder with deleted entries whose original folder no longer exists.
pub const ORPHANS: u64 = 1 << 62;
/// Names recovered from `$I30` index slack (no MFT record of their own anymore).
const SLACK: u64 = 1 << 61;

const IN_USE: u16 = 1;
const DIR: u16 = 2;
const NAMED: u16 = 4;
const TIMESTOMP: u16 = 8;
const BAD: u16 = 16;
const ADS: u16 = 32;
const RESIDENT: u16 = 64;
const ENCRYPTED: u16 = 128;
const COMPRESSED: u16 = 256;
const SPARSE: u16 = 512;
const REPARSE: u16 = 1024;
const DATA: u16 = 2048;
const PARTIAL_RUNS: u16 = 4096;

#[derive(Clone, Default)]
struct Node {
    parent: u32,
    parent_seq: u16,
    seq: u16,
    flags: u16,
    recovery: u8,
    name_off: u32,
    name_len: u16,
    size: u64,
    si: [u64; 4],
    fn_created: u64,
}

const RECOVERY_CODES: [Option<&str>; 6] = [None, Some(recovery::INTACT), Some(recovery::PARTIAL), Some(recovery::OVERWRITTEN), Some(recovery::RESIDENT), Some(recovery::EMPTY)];

fn recovery_code(r: &str) -> u8 {
    RECOVERY_CODES.iter().position(|c| *c == Some(r)).unwrap_or(0) as u8
}

#[derive(Debug, Clone)]
pub struct Attr {
    pub kind: u32,
    pub name: String,
    pub flags: u16,
    pub resident: Option<Vec<u8>>,
    pub start_vcn: u64,
    pub runs: Vec<Run>,
    pub comp_unit: u8,
    pub size: u64,
    pub init: u64,
}

pub struct Header {
    pub flags: u16,
    pub seq: u16,
    pub base: u64,
    pub links: u16,
    pub fixup_ok: bool,
}

pub struct Ntfs {
    vol: Shared,
    cluster: u64,
    clusters: u64,
    record_size: usize,
    index_size: usize,
    sector: usize,
    mft: Shared,
    records: u64,
    serial: u64,
    label: String,
    version: String,
    dirty: bool,
    bitmap: Option<Vec<u8>>,
    nodes: Vec<Node>,
    names: String,
    child_start: Vec<u32>,
    children: Vec<u32>,
    orphans: Vec<u32>,
    slack: Mutex<HashMap<u64, Entry>>,
    slack_seq: Mutex<u64>,
}

/// Applies the update sequence array; returns false when a sector was torn.
pub fn fixup(buf: &mut [u8], sector: usize) -> bool {
    let off = u16le(buf, 4) as usize;
    let count = u16le(buf, 6) as usize;
    if count < 2 || off + count * 2 > buf.len() {
        return false;
    }
    let usn = [buf[off], buf[off + 1]];
    let mut ok = true;
    for i in 1..count {
        let end = i * sector;
        if end > buf.len() {
            break;
        }
        if buf[end - 2..end] != usn {
            ok = false;
        }
        buf[end - 2] = buf[off + i * 2];
        buf[end - 1] = buf[off + i * 2 + 1];
    }
    ok
}

pub fn header(rec: &[u8], fixup_ok: bool) -> Header {
    Header { flags: u16le(rec, 22), seq: u16le(rec, 16), base: u64le(rec, 32) & 0xffff_ffff_ffff, links: u16le(rec, 18), fixup_ok }
}

pub fn decode_runs(data: &[u8], start_vcn: u64) -> Vec<Run> {
    let mut runs = Vec::new();
    let mut p = 0;
    let mut vcn = start_vcn;
    let mut lcn: i64 = 0;
    while p < data.len() && data[p] != 0 && runs.len() < 1 << 20 {
        let h = data[p];
        let (ls, os) = ((h & 0x0f) as usize, (h >> 4) as usize);
        p += 1;
        if ls == 0 || ls > 8 || os > 8 || p + ls + os > data.len() {
            break;
        }
        let len = crate::forensics::util::uint_le(&data[p..p + ls]);
        p += ls;
        let at = if os == 0 {
            None
        } else {
            lcn += crate::forensics::util::int_le(&data[p..p + os]);
            p += os;
            (lcn >= 0).then_some(lcn as u64)
        };
        if len == 0 {
            break;
        }
        runs.push(Run { vcn, len, lcn: at });
        vcn += len;
    }
    runs
}

pub fn attributes(rec: &[u8]) -> Vec<Attr> {
    let mut out = Vec::new();
    let mut p = u16le(rec, 20) as usize;
    let used = (u32le(rec, 24) as usize).min(rec.len());
    while p + 16 <= used {
        let kind = u32le(rec, p);
        if kind == 0xffff_ffff || kind == 0 {
            break;
        }
        let len = u32le(rec, p + 4) as usize;
        if len < 16 || p + len > rec.len() {
            break;
        }
        let a = &rec[p..p + len];
        let name = {
            let (nl, no) = (a[9] as usize, u16le(a, 10) as usize);
            a.get(no..no + nl * 2).map(utf16).unwrap_or_default()
        };
        let flags = u16le(a, 12);
        if a[8] == 0 {
            let (vl, vo) = (u32le(a, 16) as usize, u16le(a, 20) as usize);
            let value = a.get(vo..vo + vl).map(|v| v.to_vec()).unwrap_or_default();
            out.push(Attr { kind, name, flags, size: value.len() as u64, init: value.len() as u64, resident: Some(value), start_vcn: 0, runs: Vec::new(), comp_unit: 0 });
        } else if len >= 64 {
            let start_vcn = u64le(a, 16);
            let ro = u16le(a, 32) as usize;
            let runs = a.get(ro..).map(|d| decode_runs(d, start_vcn)).unwrap_or_default();
            out.push(Attr { kind, name, flags, resident: None, start_vcn, runs, comp_unit: a[34], size: u64le(a, 48), init: u64le(a, 56) });
        }
        p += len;
    }
    out
}

/// The `$FILE_NAME` structure (attribute value or index key).
pub struct FileName {
    pub parent: u64,
    pub parent_seq: u16,
    pub times: [u64; 4],
    pub size: u64,
    pub flags: u32,
    pub namespace: u8,
    pub name: String,
}

pub fn file_name(v: &[u8]) -> Option<FileName> {
    if v.len() < 66 {
        return None;
    }
    let len = v[64] as usize;
    let name = utf16(v.get(66..66 + len * 2)?);
    let r = u64le(v, 0);
    Some(FileName { parent: r & 0xffff_ffff_ffff, parent_seq: (r >> 48) as u16, times: [u64le(v, 8), u64le(v, 16), u64le(v, 24), u64le(v, 32)], size: u64le(v, 48), flags: u32le(v, 56), namespace: v[65], name })
}

fn name_rank(ns: u8) -> u8 {
    match ns {
        1 | 3 => 3,
        0 => 2,
        _ => 1,
    }
}

impl Ntfs {
    pub fn open(vol: Shared) -> Result<Self, String> {
        let boot = read_vec(vol.as_ref(), 0, 512).map_err(|e| e.to_string())?;
        if &boot[3..11] != b"NTFS    " {
            return Err("Setor de inicialização NTFS inválido.".into());
        }
        let sector = u16le(&boot, 11) as usize;
        let spc = boot[13];
        let spc = if spc > 0x80 { 1u64 << (256 - spc as u32) } else { spc as u64 };
        let cluster = sector as u64 * spc;
        if !(256..=4096).contains(&sector) || cluster == 0 || cluster > 2 << 20 {
            return Err("Geometria NTFS inválida.".into());
        }
        let size_field = |v: u8| -> usize {
            let v = v as i8;
            if v < 0 {
                1usize << (-v as u32)
            } else {
                v as usize * cluster as usize
            }
        };
        let record_size = size_field(boot[0x40]);
        let index_size = size_field(boot[0x44]);
        if !(256..=65536).contains(&record_size) {
            return Err("Tamanho de registro MFT inválido.".into());
        }
        let clusters = u64le(&boot, 0x28) / spc;
        let mft_lcn = u64le(&boot, 0x30);
        let mut rec0 = read_vec(vol.as_ref(), mft_lcn * cluster, record_size).map_err(|e| format!("MFT inacessível: {e}"))?;
        if !rec0.starts_with(b"FILE") {
            // The mirror keeps a copy of the first records.
            let mirr = u64le(&boot, 0x38);
            rec0 = read_vec(vol.as_ref(), mirr * cluster, record_size).map_err(|e| e.to_string())?;
            if !rec0.starts_with(b"FILE") {
                return Err("O primeiro registro da MFT está danificado (e o espelho também).".into());
            }
        }
        fixup(&mut rec0, sector);
        let mut attrs = attributes(&rec0);
        let data_of = |attrs: &[Attr]| -> (Vec<Run>, u64) {
            let mut pieces: Vec<&Attr> = attrs.iter().filter(|a| a.kind == 0x80 && a.name.is_empty()).collect();
            pieces.sort_by_key(|a| a.start_vcn);
            let size = pieces.iter().find(|a| a.start_vcn == 0).map(|a| a.size).unwrap_or(0);
            (pieces.iter().flat_map(|a| a.runs.iter().copied()).collect(), size)
        };
        let (mut runs, mut size) = data_of(&attrs);
        // A fragmented MFT keeps the rest of its runs in extension records.
        if let Some(list) = attrs.iter().find(|a| a.kind == 0x20).cloned() {
            let boot_mft: Shared = Arc::new(RunSource { volume: vol.clone(), runs: runs.clone(), cluster, size: size.max(record_size as u64 * 64), initialized: u64::MAX });
            let raw = match &list.resident {
                Some(v) => v.clone(),
                None => read_some(&RunSource { volume: vol.clone(), runs: list.runs.clone(), cluster, size: list.size, initialized: list.init }, 0, list.size as usize).unwrap_or_default(),
            };
            for r in list_refs(&raw).into_iter().filter(|&r| r != 0) {
                if let Ok(mut ext) = read_vec(boot_mft.as_ref(), r * record_size as u64, record_size) {
                    if ext.starts_with(b"FILE") {
                        fixup(&mut ext, sector);
                        attrs.extend(attributes(&ext));
                    }
                }
            }
            (runs, size) = data_of(&attrs);
        }
        if runs.is_empty() || size == 0 {
            return Err("A MFT não descreve seus próprios dados.".into());
        }
        let mft: Shared = Arc::new(RunSource { volume: vol.clone(), runs, cluster, size, initialized: size });
        let records = size / record_size as u64;
        let mut fs = Ntfs {
            vol,
            cluster,
            clusters,
            record_size,
            index_size,
            sector,
            mft,
            records,
            serial: u64le(&boot, 0x48),
            label: String::new(),
            version: String::new(),
            dirty: false,
            bitmap: None,
            nodes: Vec::new(),
            names: String::new(),
            child_start: Vec::new(),
            children: Vec::new(),
            orphans: Vec::new(),
            slack: Mutex::new(HashMap::new()),
            slack_seq: Mutex::new(0),
        };
        if let Ok(attrs) = fs.attrs_full(3) {
            if let Some(v) = attrs.iter().find(|a| a.kind == 0x60).and_then(|a| a.resident.clone()) {
                fs.label = utf16(&v);
            }
            if let Some(v) = attrs.iter().find(|a| a.kind == 0x70).and_then(|a| a.resident.clone()) {
                fs.version = format!("{}.{}", u8at(&v, 8), u8at(&v, 9));
                fs.dirty = u16le(&v, 10) & 1 != 0;
            }
        }
        if let Ok(src) = fs.open_attr(6, 0x80, "") {
            if src.len() <= 512 << 20 {
                fs.bitmap = read_some(src.as_ref(), 0, src.len() as usize).ok();
            }
        }
        fs.build_index()?;
        Ok(fs)
    }

    pub fn record(&self, n: u64) -> Result<(Header, Vec<u8>), String> {
        if n >= self.records {
            return Err(format!("Registro MFT {n} fora da tabela."));
        }
        let mut rec = read_vec(self.mft.as_ref(), n * self.record_size as u64, self.record_size).map_err(|e| e.to_string())?;
        if !rec.starts_with(b"FILE") {
            return Err(format!("Registro MFT {n} vazio ou danificado."));
        }
        let ok = fixup(&mut rec, self.sector);
        Ok((header(&rec, ok), rec))
    }

    /// Attributes of a record, including those kept in extension records.
    pub fn attrs_full(&self, n: u64) -> Result<Vec<Attr>, String> {
        let (_, rec) = self.record(n)?;
        let mut attrs = attributes(&rec);
        if let Some(list) = attrs.iter().find(|a| a.kind == 0x20).cloned() {
            let raw = match &list.resident {
                Some(v) => v.clone(),
                None => read_some(&RunSource { volume: self.vol.clone(), runs: list.runs.clone(), cluster: self.cluster, size: list.size, initialized: list.init }, 0, list.size.min(16 << 20) as usize).unwrap_or_default(),
            };
            let mut seen = HashSet::new();
            for r in list_refs(&raw) {
                if r == n || !seen.insert(r) {
                    continue;
                }
                if let Ok((h, ext)) = self.record(r) {
                    if h.base == n {
                        attrs.extend(attributes(&ext));
                    }
                }
            }
        }
        Ok(attrs)
    }

    fn source_of(&self, pieces: &[&Attr]) -> Result<Shared, String> {
        let first = pieces.iter().find(|a| a.start_vcn == 0).or(pieces.first()).ok_or("Fluxo inexistente.")?;
        if let Some(v) = &first.resident {
            return Ok(Arc::new(Bytes(v.clone())));
        }
        let mut sorted: Vec<&&Attr> = pieces.iter().collect();
        sorted.sort_by_key(|a| a.start_vcn);
        let runs: Vec<Run> = sorted.iter().flat_map(|a| a.runs.iter().copied()).collect();
        if first.flags & 0x0001 != 0 && first.comp_unit > 0 {
            let unit = 1u64 << first.comp_unit;
            return Ok(Arc::new(Blocks::new(Compressed { vol: self.vol.clone(), runs, cluster: self.cluster, unit, size: first.size }, 16)));
        }
        Ok(Arc::new(RunSource { volume: self.vol.clone(), runs, cluster: self.cluster, size: first.size, initialized: first.init.min(first.size) }))
    }

    pub fn open_attr(&self, n: u64, kind: u32, name: &str) -> Result<Shared, String> {
        let attrs = self.attrs_full(n)?;
        let pieces: Vec<&Attr> = attrs.iter().filter(|a| a.kind == kind && a.name == name).collect();
        if pieces.is_empty() {
            return Err(if name.is_empty() { "O arquivo não tem conteúdo.".into() } else { format!("Fluxo “{name}” inexistente.") });
        }
        self.source_of(&pieces)
    }

    fn build_index(&mut self) -> Result<(), String> {
        let n = self.records as usize;
        let mut nodes = vec![Node::default(); n];
        let mut names = String::new();
        let mut ext_updates: Vec<(u64, u64, u16, Option<FileName>)> = Vec::new();
        let per = (4 << 20) / self.record_size;
        let mut buf = Vec::new();
        let mut start = 0usize;
        while start < n {
            crate::operations::check()?;
            let count = per.min(n - start);
            buf.resize(count * self.record_size, 0);
            let got = read_some(self.mft.as_ref(), start as u64 * self.record_size as u64, buf.len()).map_err(|e| e.to_string())?;
            buf[..got.len()].copy_from_slice(&got);
            buf[got.len()..].fill(0);
            for i in 0..count {
                let rec = &mut buf[i * self.record_size..(i + 1) * self.record_size];
                if !rec.starts_with(b"FILE") {
                    continue;
                }
                let ok = fixup(rec, self.sector);
                let h = header(rec, ok);
                let attrs = attributes(rec);
                let idx = start + i;
                if h.base != 0 && h.base != idx as u64 {
                    // Extension record: carries the base record's data size or names.
                    let data = attrs.iter().find(|a| a.kind == 0x80 && a.name.is_empty() && a.start_vcn == 0).map(|a| a.size);
                    let fname = attrs.iter().filter(|a| a.kind == 0x30).filter_map(|a| a.resident.as_deref().and_then(file_name)).max_by_key(|f| name_rank(f.namespace));
                    if data.is_some() || fname.is_some() {
                        ext_updates.push((h.base, data.unwrap_or(u64::MAX), 0, fname));
                    }
                    continue;
                }
                let node = &mut nodes[idx];
                node.seq = h.seq;
                node.flags |= if h.flags & 1 != 0 { IN_USE } else { 0 } | if h.flags & 2 != 0 { DIR } else { 0 } | if ok { 0 } else { BAD };
                let mut best: Option<FileName> = None;
                for a in &attrs {
                    match a.kind {
                        0x10 => {
                            if let Some(v) = &a.resident {
                                node.si = [u64le(v, 0), u64le(v, 8), u64le(v, 24), u64le(v, 16)];
                                let fa = u32le(v, 32);
                                if fa & 0x4000 != 0 {
                                    node.flags |= ENCRYPTED;
                                }
                                if fa & 0x400 != 0 {
                                    node.flags |= REPARSE;
                                }
                            }
                        }
                        0x20 => node.flags |= PARTIAL_RUNS,
                        0x30 => {
                            if let Some(f) = a.resident.as_deref().and_then(file_name) {
                                if best.as_ref().map(|b| name_rank(f.namespace) > name_rank(b.namespace)).unwrap_or(true) {
                                    best = Some(f);
                                }
                            }
                        }
                        0x80 if a.name.is_empty() => {
                            node.flags |= DATA;
                            if a.start_vcn == 0 {
                                node.size = a.size;
                            }
                            if a.resident.is_some() {
                                node.flags |= RESIDENT;
                            }
                            if a.flags & 1 != 0 {
                                node.flags |= COMPRESSED;
                            }
                            if a.flags & 0x8000 != 0 {
                                node.flags |= SPARSE;
                            }
                        }
                        0x80 => node.flags |= ADS,
                        _ => {}
                    }
                }
                if let Some(f) = best {
                    node.flags |= NAMED;
                    node.parent = f.parent.min(u32::MAX as u64) as u32;
                    node.parent_seq = f.parent_seq;
                    node.fn_created = f.times[0];
                    node.name_off = names.len() as u32;
                    node.name_len = f.name.len().min(u16::MAX as usize) as u16;
                    names.push_str(&f.name[..node.name_len as usize]);
                    if node.flags & DIR == 0 && node.flags & DATA == 0 {
                        node.size = f.size;
                    }
                    let (si_c, si_m, fn_c) = (node.si[0], node.si[1], f.times[0]);
                    if si_c > 0 && fn_c > 0 && (si_c + 10_000_000 < fn_c || (si_c % 10_000_000 == 0 && si_m % 10_000_000 == 0 && fn_c % 10_000_000 != 0)) {
                        node.flags |= TIMESTOMP;
                    }
                }
                if node.flags & IN_USE == 0 && node.flags & DIR == 0 {
                    node.recovery = if node.flags & RESIDENT != 0 {
                        recovery_code(recovery::RESIDENT)
                    } else if node.size == 0 {
                        recovery_code(recovery::EMPTY)
                    } else if node.flags & PARTIAL_RUNS != 0 {
                        0
                    } else if let (Some(bitmap), Some(a)) = (&self.bitmap, attrs.iter().find(|a| a.kind == 0x80 && a.name.is_empty())) {
                        let (used, total) = allocated_share(&a.runs, bitmap);
                        recovery_code(recovery_from_share(used, total))
                    } else {
                        0
                    };
                }
            }
            start += count;
            crate::operations::report_progress("imagem", "ntfs-index", "Lendo a MFT", start, n, "registros", 0);
        }
        for (base, size, _, fname) in ext_updates {
            let Some(node) = nodes.get_mut(base as usize) else { continue };
            if size != u64::MAX {
                node.size = size;
            }
            if let Some(f) = fname {
                if node.flags & NAMED == 0 {
                    node.flags |= NAMED;
                    node.parent = f.parent.min(u32::MAX as u64) as u32;
                    node.parent_seq = f.parent_seq;
                    node.fn_created = f.times[0];
                    node.name_off = names.len() as u32;
                    node.name_len = f.name.len().min(u16::MAX as usize) as u16;
                    names.push_str(&f.name[..node.name_len as usize]);
                }
            }
        }
        // Children in CSR form; deleted entries whose folder was reused become orphans.
        let mut counts = vec![0u32; n + 1];
        let mut orphans = Vec::new();
        let mut placed = vec![u32::MAX; n];
        for (i, node) in nodes.iter().enumerate() {
            if node.flags & NAMED == 0 || i as u64 == ROOT && node.parent as u64 == ROOT {
                continue;
            }
            let p = node.parent as usize;
            // Deleting a record bumps its sequence number: a deleted folder still owns
            // the entries that point to the sequence it had.
            let parent_ok = nodes.get(p).map(|pn| pn.flags & DIR != 0 && (pn.seq == node.parent_seq || node.parent_seq == 0 || (pn.flags & IN_USE == 0 && pn.seq == node.parent_seq.wrapping_add(1)))).unwrap_or(false);
            if parent_ok && p != i {
                counts[p] += 1;
                placed[i] = p as u32;
            } else {
                orphans.push(i as u32);
            }
        }
        let mut child_start = vec![0u32; n + 1];
        for i in 0..n {
            child_start[i + 1] = child_start[i] + counts[i];
        }
        let mut fill = child_start.clone();
        let mut children = vec![0u32; child_start[n] as usize];
        for (i, &p) in placed.iter().enumerate() {
            if p != u32::MAX {
                children[fill[p as usize] as usize] = i as u32;
                fill[p as usize] += 1;
            }
        }
        self.nodes = nodes;
        self.names = names;
        self.child_start = child_start;
        self.children = children;
        self.orphans = orphans;
        Ok(())
    }

    fn name_of(&self, i: usize) -> &str {
        let n = &self.nodes[i];
        self.names.get(n.name_off as usize..n.name_off as usize + n.name_len as usize).unwrap_or("")
    }

    fn entry_of(&self, i: usize) -> Entry {
        let n = &self.nodes[i];
        let deleted = n.flags & IN_USE == 0;
        let mut flags = Vec::new();
        if n.flags & TIMESTOMP != 0 {
            flags.push("Datas possivelmente alteradas".into());
        }
        if n.flags & ADS != 0 {
            flags.push("Fluxos alternativos".into());
        }
        if n.flags & ENCRYPTED != 0 {
            flags.push("Criptografado (EFS)".into());
        }
        if n.flags & COMPRESSED != 0 {
            flags.push("Compactado".into());
        }
        if n.flags & REPARSE != 0 {
            flags.push("Ponto de nova análise".into());
        }
        if n.flags & BAD != 0 {
            flags.push("Registro danificado".into());
        }
        let recovery = RECOVERY_CODES.get(n.recovery as usize).copied().flatten();
        Entry {
            id: i as u64,
            parent: if self.orphans.binary_search(&(i as u32)).is_ok() { ORPHANS } else { n.parent as u64 },
            name: self.name_of(i).to_string(),
            dir: n.flags & DIR != 0,
            size: if n.flags & DIR != 0 { 0 } else { n.size },
            deleted,
            recovery: if deleted && n.flags & DIR == 0 { recovery } else { None },
            created: filetime_iso(n.si[0]),
            modified: filetime_iso(n.si[1]),
            accessed: filetime_iso(n.si[2]),
            changed: filetime_iso(n.si[3]),
            origin: "MFT",
            record: Some(i as u64),
            flags,
            streams: Vec::new(),
            extra: Vec::new(),
            readable: n.flags & DIR == 0 && n.flags & DATA != 0 && (!deleted || recovery != Some(recovery::OVERWRITTEN)),
        }
    }

    /// Live and slack entries of a directory's `$I30` index.
    fn index_slack(&self, dir: u64, known: &HashSet<(u64, String)>) -> Vec<Entry> {
        let Ok(attrs) = self.attrs_full(dir) else { return Vec::new() };
        let alloc: Vec<&Attr> = attrs.iter().filter(|a| a.kind == 0xA0 && a.name == "$I30").collect();
        if alloc.is_empty() {
            return Vec::new();
        }
        let Ok(src) = self.source_of(&alloc) else { return Vec::new() };
        let mut out = Vec::new();
        let size = self.index_size.max(512);
        let blocks = (src.len() / size as u64).min(65536);
        for b in 0..blocks {
            let Ok(mut rec) = read_vec(src.as_ref(), b * size as u64, size) else { break };
            if !rec.starts_with(b"INDX") {
                continue;
            }
            fixup(&mut rec, self.sector);
            let total = 24 + u32le(&rec, 28) as usize;
            let allocated = (24 + u32le(&rec, 32) as usize).min(rec.len());
            let mut p = total.div_ceil(8) * 8;
            while p + 0x52 <= allocated {
                let key_len = u16le(&rec, p + 10) as usize;
                let fname = (key_len >= 0x42).then(|| rec.get(p + 16..p + 16 + key_len).and_then(file_name)).flatten();
                match fname {
                    Some(f) if f.parent == dir && !f.name.is_empty() && f.namespace <= 3 && f.namespace != 2 && filetime_ms(f.times[0]).is_some() && f.name.chars().all(|c| !c.is_control()) => {
                        let r = u64le(&rec, p) & 0xffff_ffff_ffff;
                        if !known.contains(&(r, f.name.clone())) && !out.iter().any(|e: &Entry| e.name == f.name && e.record == Some(r)) {
                            let node = self.nodes.get(r as usize);
                            let same = node.map(|n| n.seq == (u64le(&rec, p) >> 48) as u16 && n.flags & IN_USE == 0).unwrap_or(false);
                            let mut seq = self.slack_seq.lock();
                            *seq += 1;
                            let dir_flag = f.flags & 0x1000_0000 != 0;
                            out.push(Entry {
                                id: SLACK | *seq,
                                parent: dir,
                                name: f.name.clone(),
                                dir: dir_flag,
                                size: f.size,
                                deleted: true,
                                recovery: if dir_flag { None } else if same { RECOVERY_CODES.get(node.unwrap().recovery as usize).copied().flatten() } else { Some(recovery::NAME_ONLY) },
                                created: filetime_iso(f.times[0]),
                                modified: filetime_iso(f.times[1]),
                                accessed: filetime_iso(f.times[3]),
                                changed: filetime_iso(f.times[2]),
                                origin: "Índice $I30",
                                record: Some(r),
                                flags: vec!["Nome recuperado da folga do índice".into()],
                                streams: Vec::new(),
                                extra: Vec::new(),
                                readable: same && !dir_flag,
                            });
                        }
                        p += 8;
                    }
                    _ => p += 8,
                }
            }
        }
        let mut slack = self.slack.lock();
        for e in &out {
            slack.insert(e.id, e.clone());
        }
        out
    }

    fn resolve(&self, id: u64) -> u64 {
        if id & SLACK != 0 && id & ORPHANS == 0 {
            if let Some(e) = self.slack.lock().get(&id) {
                return e.record.unwrap_or(id);
            }
        }
        id
    }

    pub fn deleted_count(&self) -> u64 {
        self.nodes.iter().filter(|n| n.flags & NAMED != 0 && n.flags & IN_USE == 0).count() as u64
    }
}

fn list_refs(raw: &[u8]) -> Vec<u64> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 26 <= raw.len() {
        let len = u16le(raw, p + 4) as usize;
        if len < 26 {
            break;
        }
        out.push(u64le(raw, p + 16) & 0xffff_ffff_ffff);
        p += len;
    }
    out
}

impl FileSystem for Ntfs {
    fn info(&self) -> FsInfo {
        let free = self.bitmap.as_ref().map(|b| {
            let used: u64 = b.iter().map(|x| x.count_ones() as u64).sum();
            self.clusters.saturating_sub(used) * self.cluster
        });
        let mut details = vec![("Versão NTFS".into(), self.version.clone()), ("Número de série".into(), format!("{:016X}", self.serial)), ("Registros na MFT".into(), self.records.to_string()), ("Tamanho do registro".into(), format!("{} bytes", self.record_size))];
        if self.dirty {
            details.push(("Estado".into(), "Marcado como sujo (desligamento sem desmontar)".into()));
        }
        FsInfo {
            kind: "NTFS".into(),
            label: self.label.clone(),
            cluster_size: self.cluster,
            total_bytes: self.clusters * self.cluster,
            free_bytes: free,
            details,
            entries: self.nodes.iter().filter(|n| n.flags & NAMED != 0).count() as u64,
            deleted: self.deleted_count(),
            separator: '\\',
        }
    }
    fn root(&self) -> u64 {
        ROOT
    }
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String> {
        if dir == ORPHANS {
            return Ok(self.orphans.iter().map(|&i| self.entry_of(i as usize)).collect());
        }
        let d = dir as usize;
        if d >= self.nodes.len() {
            return Err("Pasta inexistente.".into());
        }
        let range = self.child_start[d] as usize..self.child_start[d + 1] as usize;
        let mut out: Vec<Entry> = self.children[range].iter().map(|&i| self.entry_of(i as usize)).collect();
        let known: HashSet<(u64, String)> = out.iter().map(|e| (e.id, e.name.clone())).collect();
        out.extend(self.index_slack(dir, &known));
        if dir == ROOT && !self.orphans.is_empty() {
            out.push(Entry { id: ORPHANS, parent: ROOT, name: "$OrphanFiles".into(), dir: true, origin: "Virtual", flags: vec![format!("{} itens apagados cuja pasta original não existe mais", self.orphans.len())], ..Default::default() });
        }
        Ok(out)
    }
    fn stat(&self, id: u64) -> Result<Entry, String> {
        if id == ORPHANS {
            return Ok(Entry { id, parent: ROOT, name: "$OrphanFiles".into(), dir: true, origin: "Virtual", ..Default::default() });
        }
        if id & SLACK != 0 {
            return self.slack.lock().get(&id).cloned().ok_or_else(|| "Abra a pasta novamente.".into());
        }
        let i = id as usize;
        if i >= self.nodes.len() {
            return Err("Registro inexistente.".into());
        }
        let mut e = self.entry_of(i);
        let (h, _) = self.record(id)?;
        let attrs = self.attrs_full(id)?;
        let mut names = Vec::new();
        for a in &attrs {
            match a.kind {
                0x30 => {
                    if let Some(f) = a.resident.as_deref().and_then(file_name) {
                        let ns = ["POSIX", "Win32", "DOS", "Win32+DOS"].get(f.namespace as usize).copied().unwrap_or("?");
                        names.push(format!("{} ({ns})", f.name));
                        if e.extra.iter().all(|(k, _)| k != "Criado ($FILE_NAME)") {
                            for (label, t) in [("Criado ($FILE_NAME)", f.times[0]), ("Modificado ($FILE_NAME)", f.times[1]), ("Registro alterado ($FILE_NAME)", f.times[2]), ("Acessado ($FILE_NAME)", f.times[3])] {
                                if let Some(v) = filetime_iso(t) {
                                    e.extra.push((label.into(), v));
                                }
                            }
                        }
                    }
                }
                0x80 if !a.name.is_empty() && a.start_vcn == 0 => e.streams.push(Stream { name: a.name.clone(), size: a.size }),
                0x10 => {
                    if let Some(v) = &a.resident {
                        let fa = u32le(v, 32);
                        for (bit, label) in [(0x2, "Oculto"), (0x4, "Sistema"), (0x1, "Somente leitura"), (0x200, "Esparso"), (0x100, "Temporário")] {
                            if fa & bit != 0 && !e.flags.iter().any(|f| f == label) {
                                e.flags.push(label.into());
                            }
                        }
                        if v.len() >= 72 {
                            e.extra.push(("USN".into(), u64le(v, 64).to_string()));
                        }
                    }
                }
                _ => {}
            }
        }
        if names.len() > 1 {
            e.extra.push(("Nomes".into(), names.join(" · ")));
        }
        e.extra.push(("Registro MFT".into(), format!("{id} (sequência {})", h.seq)));
        e.extra.push(("Vínculos".into(), h.links.to_string()));
        if !h.fixup_ok {
            e.extra.push(("Integridade".into(), "Setores do registro não conferem (gravação interrompida)".into()));
        }
        if let Some(zone) = e.streams.iter().find(|s| s.name == "Zone.Identifier") {
            if zone.size < 4096 {
                if let Ok(src) = self.open_attr(id, 0x80, "Zone.Identifier") {
                    let text = String::from_utf8_lossy(&read_some(src.as_ref(), 0, 4096).unwrap_or_default()).into_owned();
                    for line in text.lines() {
                        if let Some((k, v)) = line.split_once('=') {
                            let label = match k.trim() {
                                "ZoneId" => "Zona de origem",
                                "HostUrl" => "Baixado de",
                                "ReferrerUrl" => "Página de origem",
                                _ => continue,
                            };
                            let v = if k.trim() == "ZoneId" { format!("{} ({})", v.trim(), ["Computador local", "Intranet", "Sites confiáveis", "Internet", "Sites restritos"].get(v.trim().parse::<usize>().unwrap_or(9)).unwrap_or(&"?")) } else { v.trim().to_string() };
                            e.extra.push((label.into(), v));
                        }
                    }
                }
            }
        }
        Ok(e)
    }
    fn open(&self, id: u64, stream: &str) -> Result<Shared, String> {
        let id = self.resolve(id);
        self.open_attr(id, 0x80, stream)
    }
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
        for i in 0..self.nodes.len() {
            if i % 4096 == 0 {
                crate::operations::check()?;
            }
            if self.nodes[i].flags & NAMED == 0 || i as u64 == ROOT {
                continue;
            }
            let e = self.entry_of(i);
            let path = self.path(i as u64);
            if !visit(&e, &path) {
                break;
            }
        }
        Ok(())
    }
    fn path(&self, id: u64) -> String {
        if id == ROOT {
            return String::new();
        }
        if id == ORPHANS {
            return "$OrphanFiles".into();
        }
        if id & SLACK != 0 {
            let e = self.slack.lock().get(&id).cloned();
            return e.map(|e| {
                let p = self.path(e.parent);
                if p.is_empty() { e.name } else { format!("{p}\\{}", e.name) }
            }).unwrap_or_default();
        }
        let mut parts = Vec::new();
        let mut cur = id as usize;
        for _ in 0..256 {
            if cur as u64 == ROOT || cur >= self.nodes.len() {
                break;
            }
            parts.push(self.name_of(cur).to_string());
            if self.orphans.binary_search(&(cur as u32)).is_ok() {
                parts.push("$OrphanFiles".into());
                break;
            }
            cur = self.nodes[cur].parent as usize;
        }
        parts.reverse();
        parts.join("\\")
    }
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String> {
        let bitmap = self.bitmap.as_ref().ok_or("O mapa de alocação ($Bitmap) não pôde ser lido.")?;
        Ok(free_from_bitmap(bitmap, self.clusters, self.cluster, 0))
    }
}

/// NTFS compressed data: units of 16 clusters, each stored raw, compressed or sparse.
struct Compressed {
    vol: Shared,
    runs: Vec<Run>,
    cluster: u64,
    unit: u64,
    size: u64,
}

impl BlockDevice for Compressed {
    fn block_size(&self) -> usize {
        (self.unit * self.cluster) as usize
    }
    fn len(&self) -> u64 {
        self.size
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let bs = self.unit * self.cluster;
        let want = (self.size - index * bs).min(bs) as usize;
        let first = index * self.unit;
        let mut data = Vec::new();
        let mut allocated = 0;
        for vcn in first..first + self.unit {
            let i = self.runs.partition_point(|r| r.vcn + r.len <= vcn);
            match self.runs.get(i).filter(|r| r.vcn <= vcn).and_then(|r| r.lcn.map(|l| l + (vcn - r.vcn))) {
                Some(lcn) => {
                    allocated += 1;
                    let mut c = vec![0u8; self.cluster as usize];
                    let _ = crate::forensics::io::read_exact_at(self.vol.as_ref(), lcn * self.cluster, &mut c);
                    data.extend_from_slice(&c);
                }
                None => break,
            }
        }
        *out = if allocated == 0 {
            Vec::new()
        } else if allocated == self.unit {
            data
        } else {
            lznt1::decompress(&data, bs as usize).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        };
        out.resize(want, 0);
        Ok(())
    }
}
