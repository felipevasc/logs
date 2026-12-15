//! Microsoft virtual disks: VHD (fixed, dynamic, differencing) and VHDX.

use super::ContainerInfo;
use crate::forensics::io::{read_some, read_vec, BlockDevice, Blocks, FileSource, Shared, Slice, Source};
use crate::forensics::util::{guid, u16le, u32be, u32le, u64be, u64le};
use std::io;
use std::path::Path;
use std::sync::Arc;

// ------------------------------------------------------------------ VHD

struct Dynamic {
    file: FileSource,
    bat: Vec<u32>,
    block_size: usize,
    bitmap_size: u64,
    len: u64,
    parent: Option<Shared>,
}

impl BlockDevice for Dynamic {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let start = index * self.block_size as u64;
        let want = (self.len - start).min(self.block_size as u64) as usize;
        let entry = self.bat.get(index as usize).copied().unwrap_or(u32::MAX);
        if entry == u32::MAX {
            match &self.parent {
                Some(p) => *out = read_some(p.as_ref(), start, want)?,
                None => out.clear(),
            }
            out.resize(want, 0);
            return Ok(());
        }
        let base = entry as u64 * 512;
        *out = read_some(&self.file, base + self.bitmap_size, want)?;
        out.resize(want, 0);
        if let Some(parent) = &self.parent {
            // Differencing: sectors whose bit is clear come from the parent.
            let bitmap = read_vec(&self.file, base, self.bitmap_size as usize)?;
            for s in 0..want / 512 {
                if bitmap[s / 8] & (0x80 >> (s % 8)) == 0 {
                    let from = read_some(parent.as_ref(), start + s as u64 * 512, 512)?;
                    out[s * 512..s * 512 + from.len()].copy_from_slice(&from);
                }
            }
        }
        Ok(())
    }
}

pub fn is_vhd(file: &FileSource) -> bool {
    let len = file.len();
    len >= 512 && (read_some(file, len - 512, 8).map(|b| b == b"conectix").unwrap_or(false) || read_some(file, len.saturating_sub(511), 8).map(|b| b == b"conectix").unwrap_or(false) || read_some(file, 0, 8).map(|b| b == b"conectix").unwrap_or(false))
}

pub fn open_vhd(path: &Path, info: &mut ContainerInfo, depth: usize) -> Result<Shared, String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let len = file.len();
    let mut footer = read_some(&file, len.saturating_sub(512), 512).map_err(|e| e.to_string())?;
    if !footer.starts_with(b"conectix") {
        // Disks created before Virtual PC 2004 have a 511-byte footer; dynamic ones keep a copy at 0.
        footer = read_some(&file, len.saturating_sub(511), 511).map_err(|e| e.to_string())?;
        if !footer.starts_with(b"conectix") {
            footer = read_vec(&file, 0, 512).map_err(|e| e.to_string())?;
        }
    }
    let disk_type = u32be(&footer, 60);
    let size = u64be(&footer, 48);
    info.media_size = size;
    info.sector_size = 512;
    match disk_type {
        2 => {
            info.format = "VHD fixo".into();
            Ok(Arc::new(Slice::new(Arc::new(file), 0, size)))
        }
        3 | 4 => {
            let header_at = u64be(&footer, 16);
            let h = read_vec(&file, header_at, 1024).map_err(|_| "Cabeçalho dinâmico do VHD ausente.".to_string())?;
            if !h.starts_with(b"cxsparse") {
                return Err("Cabeçalho dinâmico do VHD inválido.".into());
            }
            let table = u64be(&h, 16);
            let entries = u32be(&h, 28) as usize;
            let block_size = u32be(&h, 32) as usize;
            if block_size == 0 || block_size % 512 != 0 || entries > 1 << 24 {
                return Err("Tabela de blocos do VHD inválida.".into());
            }
            let raw = read_vec(&file, table, entries * 4).map_err(|e| e.to_string())?;
            let bat = (0..entries).map(|i| u32be(&raw, i * 4)).collect();
            let bitmap_size = ((block_size / 512).div_ceil(8) as u64).div_ceil(512) * 512;
            let mut parent = None;
            if disk_type == 4 {
                info.format = "VHD diferencial".into();
                let name = utf16be(&h[64..576]);
                parent = find_parent(path, &name).and_then(|p| {
                    if depth > 8 {
                        return None;
                    }
                    let mut pinfo = ContainerInfo::default();
                    open_vhd(&p, &mut pinfo, depth + 1).ok()
                });
                if parent.is_none() {
                    info.warnings.push(format!("Disco pai “{name}” não encontrado na mesma pasta: setores não gravados no diferencial aparecem zerados."));
                }
            } else {
                info.format = "VHD dinâmico".into();
            }
            info.compressed = false;
            Ok(Arc::new(Blocks::new(Dynamic { file, bat, block_size, bitmap_size, len: size, parent }, 32)))
        }
        other => Err(format!("Tipo de VHD desconhecido ({other}).")),
    }
}

fn utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

fn find_parent(child: &Path, name: &str) -> Option<std::path::PathBuf> {
    let file = name.rsplit(['\\', '/']).next()?.trim();
    if file.is_empty() {
        return None;
    }
    let candidate = child.parent()?.join(file);
    candidate.is_file().then_some(candidate)
}

// ------------------------------------------------------------------ VHDX

const BAT_REGION: &str = "2DC27766-F623-4200-9D64-115E9BFD4A08";
const METADATA_REGION: &str = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
const FILE_PARAMETERS: &str = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
const VIRTUAL_DISK_SIZE: &str = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
const LOGICAL_SECTOR_SIZE: &str = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
const PARENT_LOCATOR: &str = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";

struct Vhdx {
    file: FileSource,
    bat: Vec<u64>,
    block_size: usize,
    chunk_ratio: u64,
    len: u64,
    parent: Option<Shared>,
}

impl BlockDevice for Vhdx {
    fn block_size(&self) -> usize {
        self.block_size
    }
    fn len(&self) -> u64 {
        self.len
    }
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
        let start = index * self.block_size as u64;
        let want = (self.len - start).min(self.block_size as u64) as usize;
        let slot = index + index / self.chunk_ratio;
        let entry = self.bat.get(slot as usize).copied().unwrap_or(0);
        let state = entry & 7;
        let offset = (entry >> 20) << 20;
        match state {
            6 | 7 if offset > 0 => {
                *out = read_some(&self.file, offset, want)?;
                if state == 7 {
                    if let Some(parent) = &self.parent {
                        // Partially present: the sector bitmap tells which sectors are ours.
                        let bitmap_slot = (index / self.chunk_ratio) * (self.chunk_ratio + 1) + self.chunk_ratio;
                        let bentry = self.bat.get(bitmap_slot as usize).copied().unwrap_or(0);
                        if bentry & 7 == 6 {
                            let first_sector = (index % self.chunk_ratio) * (self.block_size as u64 / 512);
                            let bmap = read_some(&self.file, ((bentry >> 20) << 20) + first_sector / 8, (self.block_size / 512).div_ceil(8))?;
                            out.resize(want, 0);
                            for s in 0..want / 512 {
                                if bmap.get(s / 8).map(|b| b & (1 << (s % 8)) == 0).unwrap_or(true) {
                                    let from = read_some(parent.as_ref(), start + s as u64 * 512, 512)?;
                                    out[s * 512..s * 512 + from.len()].copy_from_slice(&from);
                                }
                            }
                        }
                    }
                }
            }
            0 | 1 | 3 if self.parent.is_some() => *out = read_some(self.parent.as_ref().unwrap().as_ref(), start, want)?,
            _ => out.clear(),
        }
        out.resize(want, 0);
        Ok(())
    }
}

pub fn open_vhdx(path: &Path, info: &mut ContainerInfo, depth: usize) -> Result<Shared, String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let head = read_vec(&file, 0, 320 * 1024).map_err(|_| "VHDX truncado.".to_string())?;
    if !head.starts_with(b"vhdxfile") {
        return Err("Assinatura VHDX ausente.".into());
    }
    let headers = [64 * 1024usize, 128 * 1024].map(|o| (o, &head[o..o + 4096]));
    let current = headers.iter().filter(|(_, h)| h.starts_with(b"head")).max_by_key(|(_, h)| u64le(h, 8)).map(|(_, h)| *h).ok_or("Cabeçalho VHDX ausente.")?;
    if current[48..64].iter().any(|&b| b != 0) && u32le(current, 68) > 0 {
        info.warnings.push("O VHDX tem registro (log) não aplicado: as últimas gravações podem não aparecer.".into());
    }
    let regions = [192 * 1024usize, 256 * 1024].into_iter().map(|o| &head[o..o + 65536]).find(|r| r.starts_with(b"regi")).ok_or("Tabela de regiões do VHDX ausente.")?;
    let (mut bat_at, mut bat_len, mut meta_at, mut meta_len) = (0u64, 0u32, 0u64, 0u32);
    for i in 0..(u32le(regions, 8) as usize).min(2047) {
        let e = &regions[16 + i * 32..16 + i * 32 + 32];
        match guid(&e[..16]).as_str() {
            BAT_REGION => (bat_at, bat_len) = (u64le(e, 16), u32le(e, 24)),
            METADATA_REGION => (meta_at, meta_len) = (u64le(e, 16), u32le(e, 24)),
            _ => {}
        }
    }
    if bat_at == 0 || meta_at == 0 {
        return Err("Regiões do VHDX incompletas.".into());
    }
    let meta = read_vec(&file, meta_at, meta_len as usize).map_err(|e| e.to_string())?;
    if !meta.starts_with(b"metadata") {
        return Err("Metadados do VHDX inválidos.".into());
    }
    let (mut block_size, mut size, mut sector, mut has_parent, mut parent_path) = (0u32, 0u64, 512u32, false, String::new());
    for i in 0..u16le(&meta, 10) as usize {
        let e = &meta[32 + i * 32..32 + i * 32 + 32];
        let at = u32le(e, 16) as usize;
        let item = &meta[at.min(meta.len())..];
        match guid(&e[..16]).as_str() {
            FILE_PARAMETERS => {
                block_size = u32le(item, 0);
                has_parent = u32le(item, 4) & 2 != 0;
            }
            VIRTUAL_DISK_SIZE => size = u64le(item, 0),
            LOGICAL_SECTOR_SIZE => sector = u32le(item, 0),
            PARENT_LOCATOR => parent_path = parent_locator(item, u32le(e, 20) as usize),
            _ => {}
        }
    }
    if block_size == 0 || size == 0 {
        return Err("Metadados do VHDX sem tamanho de bloco ou de disco.".into());
    }
    let chunk_ratio = ((1u64 << 23) * sector as u64 / block_size as u64).max(1);
    let raw = read_vec(&file, bat_at, bat_len as usize).map_err(|e| e.to_string())?;
    let bat = (0..raw.len() / 8).map(|i| u64le(&raw, i * 8)).collect();
    let mut parent = None;
    if has_parent {
        info.format = "VHDX diferencial".into();
        parent = find_parent(path, &parent_path).filter(|_| depth < 8).and_then(|p| super::open_path(&p, &mut ContainerInfo::default(), depth + 1).ok());
        if parent.is_none() {
            info.warnings.push(format!("Disco pai “{parent_path}” não encontrado na mesma pasta: o que não foi gravado no diferencial aparece zerado."));
        }
    } else {
        info.format = "VHDX".into();
    }
    info.media_size = size;
    info.sector_size = sector;
    Ok(Arc::new(Blocks::new(Vhdx { file, bat, block_size: block_size as usize, chunk_ratio, len: size, parent }, 8)))
}

/// `relative_path`/`absolute_win32_path` entry of the parent locator key-value table.
fn parent_locator(item: &[u8], len: usize) -> String {
    let item = &item[..len.min(item.len())];
    let count = u16le(item, 18) as usize;
    let mut best = String::new();
    for i in 0..count {
        let e = 20 + i * 12;
        let (ko, vo, kl, vl) = (u32le(item, e) as usize, u32le(item, e + 4) as usize, u16le(item, e + 8) as usize, u16le(item, e + 10) as usize);
        let (Some(k), Some(v)) = (item.get(ko..ko + kl), item.get(vo..vo + vl)) else { continue };
        let key = crate::forensics::util::utf16(k);
        let value = crate::forensics::util::utf16(v);
        if key == "relative_path" || (best.is_empty() && key.contains("path")) {
            best = value;
        }
    }
    best
}
