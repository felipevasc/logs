//! QEMU qcow2 (KVM, Proxmox, OpenStack): two-level cluster tables, zlib or zstd compression.

use super::ContainerInfo;
use crate::forensics::io::{read_some, read_vec, BlockDevice, Blocks, FileSource, Lru, Shared};
use crate::forensics::util::{u32be, u64be};
use parking_lot::Mutex;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

pub const MAGIC: &[u8; 4] = b"QFI\xfb";

struct Qcow {
    file: FileSource,
    cluster_bits: u32,
    l1: Vec<u64>,
    len: u64,
    zstd: bool,
    tables: Mutex<Lru<u64, Arc<Vec<u64>>>>,
    backing: Option<Shared>,
}

impl Qcow {
    fn l2(&self, offset: u64) -> io::Result<Arc<Vec<u64>>> {
        if let Some(t) = self.tables.lock().get(&offset) {
            return Ok(t);
        }
        let n = 1usize << (self.cluster_bits - 3);
        let raw = read_vec(&self.file, offset, n * 8)?;
        let t = Arc::new((0..n).map(|i| u64be(&raw, i * 8)).collect::<Vec<_>>());
        self.tables.lock().put(offset, t.clone());
        Ok(t)
    }
}

impl BlockDevice for Qcow {
    fn block_size(&self) -> usize {
        1 << self.cluster_bits
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let cs = 1u64 << self.cluster_bits;
        let start = index * cs;
        let want = (self.len - start).min(cs) as usize;
        let per_table = 1u64 << (self.cluster_bits - 3);
        let l1e = self.l1.get((index / per_table) as usize).copied().unwrap_or(0) & 0x00ff_ffff_ffff_fe00;
        let entry = if l1e == 0 { 0 } else { self.l2(l1e)?[(index % per_table) as usize] };
        out.clear();
        if entry & (1 << 62) != 0 {
            let x = 62 - (self.cluster_bits - 8);
            let host = entry & ((1u64 << x) - 1);
            let sectors = (entry >> x) & ((1u64 << (self.cluster_bits - 8)) - 1);
            let size = ((sectors + 1) * 512 - (host & 511)) as usize;
            let data = read_some(&self.file, host, size)?;
            let ok = if self.zstd {
                ruzstd::decoding::StreamingDecoder::new(&data[..]).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?.take(cs).read_to_end(out).is_ok()
            } else {
                flate2::read::DeflateDecoder::new(&data[..]).take(cs).read_to_end(out).is_ok()
            };
            if !ok {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "cluster compactado do qcow2 inválido"));
            }
        } else {
            let host = entry & 0x00ff_ffff_ffff_fe00;
            if entry & 1 != 0 {
                // zero cluster
            } else if host != 0 {
                *out = read_some(&self.file, host, want)?;
            } else if let Some(b) = &self.backing {
                *out = read_some(b.as_ref(), start, want)?;
            }
        }
        out.resize(want, 0);
        Ok(())
    }
}

pub fn open(path: &Path, info: &mut ContainerInfo, depth: usize) -> Result<Shared, String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let h = read_vec(&file, 0, 112).map_err(|_| "qcow2 truncado.".to_string())?;
    if &h[..4] != MAGIC {
        return Err("Assinatura qcow2 ausente.".into());
    }
    let version = u32be(&h, 4);
    if version < 2 {
        return Err("qcow versão 1 não é lido; converta para qcow2.".into());
    }
    if u32be(&h, 32) != 0 {
        return Err("Imagem qcow2 criptografada: forneça uma cópia sem criptografia.".into());
    }
    let cluster_bits = u32be(&h, 20);
    if !(9..=21).contains(&cluster_bits) {
        return Err("Tamanho de cluster do qcow2 inválido.".into());
    }
    let size = u64be(&h, 24);
    let l1_size = u32be(&h, 36) as usize;
    let l1_at = u64be(&h, 40);
    let header_len = if version >= 3 { u32be(&h, 100) } else { 72 };
    let zstd = version >= 3 && header_len > 104 && h[104] == 1;
    let raw = read_vec(&file, l1_at, l1_size * 8).map_err(|e| e.to_string())?;
    let l1 = (0..l1_size).map(|i| u64be(&raw, i * 8)).collect();
    let mut backing = None;
    let (bo, bl) = (u64be(&h, 8), u32be(&h, 16) as usize);
    if bo > 0 && bl > 0 && bl < 4096 {
        let name = String::from_utf8_lossy(&read_some(&file, bo, bl).unwrap_or_default()).into_owned();
        let candidate = path.parent().map(|d| d.join(name.rsplit(['\\', '/']).next().unwrap_or(&name)));
        backing = candidate.filter(|p| p.is_file() && depth < 8).and_then(|p| super::open_path(&p, &mut ContainerInfo::default(), depth + 1).ok());
        if backing.is_none() {
            info.warnings.push(format!("Imagem base “{name}” não encontrada: o que não foi gravado nesta camada aparece zerado."));
        }
    }
    info.format = format!("qcow2 v{version}{}", if backing.is_some() { " · camada" } else { "" });
    info.media_size = size;
    info.sector_size = 512;
    Ok(Arc::new(Blocks::new(Qcow { file, cluster_bits, l1, len: size, zstd, tables: Mutex::new(Lru::new(64)), backing }, 32)))
}
