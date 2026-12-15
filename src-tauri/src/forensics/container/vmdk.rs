//! VMware disks: descriptor files with flat/sparse/zero extents, monolithic
//! sparse, split sparse (`-s001.vmdk`) and stream-optimized (compressed) extents.

use super::ContainerInfo;
use crate::forensics::io::{read_some, read_vec, BlockDevice, Blocks, Concat, FileSource, Shared, Slice, Source};
use crate::forensics::util::{u32le, u64le};
use parking_lot::Mutex;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct Sparse {
    file: FileSource,
    gd: Vec<u32>,
    gtes: usize,
    grain: u64,
    len: u64,
    compressed: bool,
    tables: Mutex<crate::forensics::io::Lru<u32, Arc<Vec<u32>>>>,
    parent: Option<Shared>,
    base: u64,
}

impl Sparse {
    fn table(&self, sector: u32) -> io::Result<Arc<Vec<u32>>> {
        if let Some(t) = self.tables.lock().get(&sector) {
            return Ok(t);
        }
        let raw = read_vec(&self.file, sector as u64 * 512, self.gtes * 4)?;
        let t = Arc::new((0..self.gtes).map(|i| u32le(&raw, i * 4)).collect::<Vec<_>>());
        self.tables.lock().put(sector, t.clone());
        Ok(t)
    }
}

impl BlockDevice for Sparse {
    fn block_size(&self) -> usize {
        (self.grain * 512) as usize
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let bs = self.grain * 512;
        let start = index * bs;
        let want = (self.len - start).min(bs) as usize;
        let gde = self.gd.get(index as usize / self.gtes).copied().unwrap_or(0);
        let gte = if gde == 0 { 0 } else { self.table(gde)?[index as usize % self.gtes] };
        match gte {
            0 => match &self.parent {
                Some(p) => *out = read_some(p.as_ref(), self.base + start, want)?,
                None => out.clear(),
            },
            1 => out.clear(),
            sector if self.compressed => {
                let at = sector as u64 * 512;
                let head = read_vec(&self.file, at, 12)?;
                let size = u32le(&head, 8) as usize;
                let data = read_vec(&self.file, at + 12, size)?;
                out.clear();
                flate2::read::ZlibDecoder::new(&data[..]).take(bs).read_to_end(out).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("grão compactado do VMDK inválido: {e}")))?;
            }
            sector => *out = read_some(&self.file, sector as u64 * 512, want)?,
        }
        out.resize(want, 0);
        Ok(())
    }
}

pub fn is_sparse(head: &[u8]) -> bool {
    head.starts_with(b"KDMV")
}
pub fn is_descriptor(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(&head[..head.len().min(1024)]);
    text.contains("# Disk DescriptorFile") || (text.contains("createType") && text.contains("RW "))
}

/// Opens a sparse extent; `parent`/`base` give the bytes of unallocated grains.
fn open_sparse(path: &Path, info: &mut ContainerInfo, parent: Option<Shared>, base: u64) -> Result<(Shared, String), String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let mut h = read_vec(&file, 0, 512).map_err(|e| e.to_string())?;
    if !h.starts_with(b"KDMV") {
        return Err(format!("{} não é uma extensão VMDK esparsa.", path.display()));
    }
    let flags = u32le(&h, 8);
    let mut gd_offset = u64le(&h, 56);
    if gd_offset == u64::MAX {
        // Stream-optimized: the real header is the footer 1 KiB before the end.
        let footer = read_vec(&file, file.len().saturating_sub(1024), 512).map_err(|e| e.to_string())?;
        if !footer.starts_with(b"KDMV") {
            return Err("VMDK stream-optimized sem rodapé.".into());
        }
        h = footer;
        gd_offset = u64le(&h, 56);
    }
    let capacity = u64le(&h, 12);
    let grain = u64le(&h, 20);
    let gtes = u32le(&h, 44) as usize;
    if grain == 0 || gtes == 0 || gtes > 1 << 16 {
        return Err("Cabeçalho VMDK inválido.".into());
    }
    let compressed = flags & 0x10000 != 0;
    if compressed {
        info.compressed = true;
    }
    let tables = capacity.div_ceil(grain).div_ceil(gtes as u64) as usize;
    let raw = read_vec(&file, gd_offset * 512, tables * 4).map_err(|e| e.to_string())?;
    let gd = (0..tables).map(|i| u32le(&raw, i * 4)).collect();
    let descriptor = {
        let (at, len) = (u64le(&h, 28), u64le(&h, 36));
        if at > 0 && len > 0 && len < 2048 {
            read_some(&file, at * 512, (len * 512) as usize).map(|b| String::from_utf8_lossy(&b).trim_end_matches('\0').to_string()).unwrap_or_default()
        } else {
            String::new()
        }
    };
    let s = Sparse { file, gd, gtes, grain, len: capacity * 512, compressed, tables: Mutex::new(crate::forensics::io::Lru::new(64)), parent, base };
    Ok((Arc::new(Blocks::new(s, 32)), descriptor))
}

struct Extent {
    sectors: u64,
    kind: String,
    file: Option<PathBuf>,
    offset: u64,
}

fn extents(descriptor: &str, dir: &Path) -> Vec<Extent> {
    let mut out = Vec::new();
    for line in descriptor.lines() {
        let line = line.trim();
        let mut parts = line.splitn(4, ' ');
        let (Some(access), Some(sectors), Some(kind)) = (parts.next(), parts.next(), parts.next()) else { continue };
        if !matches!(access, "RW" | "RDONLY" | "NOACCESS") {
            continue;
        }
        let Ok(sectors) = sectors.parse::<u64>() else { continue };
        let rest = parts.next().unwrap_or("");
        let (file, offset) = match rest.find('"').and_then(|a| rest[a + 1..].find('"').map(|b| (a, a + 1 + b))) {
            Some((a, b)) => (Some(dir.join(&rest[a + 1..b])), rest[b + 1..].trim().parse().unwrap_or(0)),
            None => (None, 0),
        };
        out.push(Extent { sectors, kind: kind.to_string(), file, offset });
    }
    out
}

fn descriptor_value(descriptor: &str, key: &str) -> Option<String> {
    descriptor.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
    })
}

pub fn open(path: &Path, info: &mut ContainerInfo, depth: usize) -> Result<Shared, String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let head = read_some(&file, 0, 4096).map_err(|e| e.to_string())?;
    let dir = path.parent().unwrap_or(Path::new("."));
    let (descriptor, sparse_self) = if is_sparse(&head) {
        let (_, d) = open_sparse(path, &mut ContainerInfo::default(), None, 0)?;
        (d, true)
    } else if file.len() < 1 << 20 && is_descriptor(&head) {
        (String::from_utf8_lossy(&read_some(&file, 0, file.len() as usize).map_err(|e| e.to_string())?).into_owned(), false)
    } else {
        return Err("Arquivo VMDK não reconhecido.".into());
    };
    let create = descriptor_value(&descriptor, "createType").unwrap_or_default();
    // Snapshots (`-000001.vmdk`) read missing grains from the parent disk.
    let parent = descriptor_value(&descriptor, "parentFileNameHint").filter(|p| !p.is_empty()).and_then(|hint| {
        let p = dir.join(hint.rsplit(['\\', '/']).next().unwrap_or(&hint));
        if depth >= 8 || !p.is_file() {
            info.warnings.push(format!("Disco pai “{hint}” não encontrado: o que não foi gravado no snapshot aparece zerado."));
            return None;
        }
        open(&p, &mut ContainerInfo::default(), depth + 1).ok()
    });
    let list = extents(&descriptor, dir);
    let mut parts: Vec<Shared> = Vec::new();
    let mut base = 0u64;
    if sparse_self && list.len() <= 1 {
        parts.push(open_sparse(path, info, parent.clone(), 0)?.0);
    } else {
        for e in &list {
            let len = e.sectors * 512;
            let part: Shared = match (e.kind.as_str(), &e.file) {
                ("FLAT" | "VMFS" | "VMFSRAW" | "VMFSRDM", Some(f)) => Arc::new(Slice::new(Arc::new(FileSource::open(f).map_err(|err| format!("Extensão {} indisponível: {err}", f.display()))?), e.offset * 512, len)),
                ("SPARSE", Some(f)) => open_sparse(f, info, parent.clone(), base)?.0,
                ("ZERO", _) => Arc::new(Zero(len)),
                (other, _) => return Err(format!("Extensão VMDK do tipo {other} ainda não é lida.")),
            };
            if part.len() < len {
                info.warnings.push("Uma extensão do VMDK é menor que o declarado; o restante aparece zerado.".into());
            }
            parts.push(Arc::new(Padded { inner: part, len }));
            base += len;
        }
    }
    if parts.is_empty() {
        return Err("O descritor VMDK não lista extensões.".into());
    }
    let source: Shared = if parts.len() == 1 { parts.pop().unwrap() } else { Arc::new(Concat::new(parts)) };
    info.format = match create.as_str() {
        "" => "VMDK".into(),
        c => format!("VMDK ({c})"),
    };
    if parent.is_some() {
        info.format.push_str(" · snapshot");
    }
    info.media_size = source.len();
    info.sector_size = 512;
    Ok(source)
}

struct Zero(u64);
impl Source for Zero {
    fn len(&self) -> u64 {
        self.0
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(self.0.saturating_sub(offset) as usize);
        buf[..n].fill(0);
        Ok(n)
    }
}

/// Keeps a declared length even when the backing extent is shorter.
struct Padded {
    inner: Shared,
    len: u64,
}
impl Source for Padded {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = buf.len().min((self.len - offset) as usize);
        let got = self.inner.read_at(offset, &mut buf[..n])?;
        buf[got..n].fill(0);
        Ok(n)
    }
}
