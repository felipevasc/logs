//! Memory images: raw/vmem, Windows crash dumps (full, kernel, bitmap), LiME,
//! ELF cores (VirtualBox/QEMU) and process minidumps. Physical memory is exposed
//! as sparse ranges; Windows x64 structures are found without symbols.

pub mod minidump;
pub mod scan;
pub mod windows;

use super::io::{read_some, FileSource, Lru, Shared, Source};
use super::util::{filetime_iso, u16le, u32le, u64le};
use parking_lot::Mutex;
use serde::Serialize;
use std::path::Path;
use std::sync::Arc;

/// Physical address space: (physical start, length, file offset).
pub struct Physical {
    file: Shared,
    runs: Vec<(u64, u64, u64)>,
    pages: Mutex<Lru<u64, Arc<Vec<u8>>>>,
}

impl Physical {
    pub fn new(file: Shared, mut runs: Vec<(u64, u64, u64)>) -> Self {
        runs.sort_by_key(|r| r.0);
        runs.retain(|r| r.1 > 0);
        Physical { file, runs, pages: Mutex::new(Lru::new(8192)) }
    }
    pub fn runs(&self) -> &[(u64, u64, u64)] {
        &self.runs
    }
    pub fn size(&self) -> u64 {
        self.runs.iter().map(|r| r.1).sum()
    }
    pub fn max_address(&self) -> u64 {
        self.runs.last().map(|r| r.0 + r.1).unwrap_or(0)
    }
    fn file_offset(&self, addr: u64) -> Option<u64> {
        let i = self.runs.partition_point(|r| r.0 + r.1 <= addr);
        let r = self.runs.get(i)?;
        (r.0 <= addr).then(|| r.2 + (addr - r.0))
    }
    /// A physical page (cached), or None when the image does not hold it.
    pub fn page(&self, addr: u64) -> Option<Arc<Vec<u8>>> {
        let base = addr & !0xfff;
        if let Some(p) = self.pages.lock().get(&base) {
            return Some(p);
        }
        let off = self.file_offset(base)?;
        let data = read_some(self.file.as_ref(), off, 4096).ok()?;
        if data.len() < 4096 {
            return None;
        }
        let p = Arc::new(data);
        self.pages.lock().put(base, p.clone());
        Some(p)
    }
    pub fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        let mut done = 0;
        while done < buf.len() {
            let a = addr + done as u64;
            let Some(p) = self.page(a) else { return false };
            let o = (a & 0xfff) as usize;
            let n = (4096 - o).min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&p[o..o + n]);
            done += n;
        }
        true
    }
    pub fn u64(&self, addr: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b).then(|| u64::from_le_bytes(b))
    }
    /// A file-backed view of the physical ranges, for the signature scanners.
    pub fn file(&self) -> &Shared {
        &self.file
    }
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct MemoryInfo {
    pub format: String,
    pub size: u64,
    pub ranges: usize,
    pub details: Vec<(String, String)>,
    pub warnings: Vec<String>,
    /// Crash dump hints: kernel page table, process list head, loaded modules.
    #[serde(skip)]
    pub dtb: Option<u64>,
    #[serde(skip)]
    pub process_head: Option<u64>,
    #[serde(skip)]
    pub module_head: Option<u64>,
}

pub enum Memory {
    Physical(Arc<Physical>, MemoryInfo),
    Minidump(minidump::Minidump, MemoryInfo),
}

pub fn looks_like_memory(path: &Path, head: &[u8]) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    head.starts_with(b"PAGEDU64") || head.starts_with(b"PAGEDUMP") || head.starts_with(b"MDMP") || u32le(head, 0) == 0x4C69_4D45 || (head.starts_with(b"\x7fELF") && u16le(head, 16) == 4) || matches!(ext.as_str(), "mem" | "vmem" | "lime" | "dmp" | "raw" | "dump" | "core" | "vmss" | "vmsn")
}

pub fn open(path: &Path) -> Result<Memory, String> {
    let file = FileSource::open(path).map_err(|e| e.to_string())?;
    let len = file.len();
    let head = read_some(&file, 0, 0x2000).map_err(|e| e.to_string())?;
    let shared: Shared = Arc::new(file);
    let mut info = MemoryInfo::default();
    if head.starts_with(b"MDMP") {
        let md = minidump::Minidump::open(shared)?;
        info.format = "Minidump de processo".into();
        info.size = md.memory_bytes();
        info.ranges = md.ranges.len();
        info.details = md.details();
        return Ok(Memory::Minidump(md, info));
    }
    let runs = if head.starts_with(b"PAGEDU64") {
        crash_dump(&shared, &head, &mut info)?
    } else if head.starts_with(b"PAGEDUMP") {
        info.format = "Crash dump do Windows 32 bits".into();
        info.warnings.push("Dumps de 32 bits só passam pela varredura de conteúdo (sem lista de processos).".into());
        vec![(0, len, 0)]
    } else if u32le(&head, 0) == 0x4C69_4D45 {
        lime(&shared, &mut info)?
    } else if head.starts_with(b"\x7fELF") && u16le(&head, 16) == 4 {
        elf(&shared, &head, &mut info)?
    } else {
        info.format = "Memória bruta".into();
        if path.extension().map(|e| e.eq_ignore_ascii_case("vmem")).unwrap_or(false) && len > 0xC000_0000 {
            info.warnings.push("Arquivo .vmem acima de 3 GiB: sem o .vmss/.vmsn ao lado, a parte alta da memória pode ficar desalinhada.".into());
        }
        vec![(0, len, 0)]
    };
    let phys = Arc::new(Physical::new(shared, runs));
    info.size = phys.size();
    info.ranges = phys.runs().len();
    Ok(Memory::Physical(phys, info))
}

fn crash_dump(file: &Shared, h: &[u8], info: &mut MemoryInfo) -> Result<Vec<(u64, u64, u64)>, String> {
    let dump_type = u32le(h, 0xF98);
    info.dtb = Some(u64le(h, 0x10) & 0x000F_FFFF_FFFF_F000);
    info.module_head = Some(u64le(h, 0x20)).filter(|&v| v != 0);
    info.process_head = Some(u64le(h, 0x28)).filter(|&v| v != 0);
    let bugcheck = u32le(h, 0x38);
    info.details.push(("Build do Windows".into(), u32le(h, 0x0C).to_string()));
    info.details.push(("Processadores".into(), u32le(h, 0x34).to_string()));
    if let Some(t) = filetime_iso(u64le(h, 0xFA8)) {
        info.details.push(("Gerado em".into(), t));
    }
    info.details.push(("Código de parada".into(), format!("0x{bugcheck:08X}{}", bugcheck_name(bugcheck).map(|n| format!(" ({n})")).unwrap_or_default())));
    let comment = super::util::asciiz(&h[0xFB0..0x1030]);
    if !comment.is_empty() && comment.chars().all(|c| !c.is_control()) {
        info.details.push(("Comentário".into(), comment));
    }
    match dump_type {
        1 => {
            info.format = "Crash dump completo (Windows x64)".into();
            let count = u32le(h, 0x88) as usize;
            let mut runs = Vec::new();
            let mut off = 0x2000u64;
            for i in 0..count.min(64) {
                let (base, pages) = (u64le(h, 0x98 + i * 16), u64le(h, 0xA0 + i * 16));
                runs.push((base * 4096, pages * 4096, off));
                off += pages * 4096;
            }
            Ok(runs)
        }
        5 | 2 => {
            let b = read_some(file.as_ref(), 0x2000, 0x38).map_err(|e| e.to_string())?;
            let sig = &b[..4];
            info.format = match sig {
                b"FDMP" => "Crash dump completo com mapa (Windows x64)".into(),
                b"SDMP" => "Crash dump de kernel (Windows x64)".into(),
                _ => "Crash dump com mapa (Windows x64)".into(),
            };
            if sig == b"SDMP" {
                info.warnings.push("Dump de kernel: a memória dos programas (linhas de comando, DLLs) não está incluída; a lista de processos e a varredura funcionam.".into());
            }
            let first = u64le(&b, 0x20);
            let pages = u64le(&b, 0x30);
            if first == 0 || first % 4096 != 0 || first > file.len() || pages == 0 || pages > 1 << 36 {
                return Err("Formato do mapa de páginas deste crash dump não reconhecido.".into());
            }
            let bitmap = read_some(file.as_ref(), 0x2038, pages.div_ceil(8) as usize).map_err(|e| e.to_string())?;
            let mut runs: Vec<(u64, u64, u64)> = Vec::new();
            let mut off = first;
            for p in 0..pages {
                if bitmap.get((p / 8) as usize).map(|b| b & (1 << (p % 8)) != 0).unwrap_or(false) {
                    match runs.last_mut() {
                        Some(r) if r.0 + r.1 == p * 4096 => r.1 += 4096,
                        _ => runs.push((p * 4096, 4096, off)),
                    }
                    off += 4096;
                }
            }
            Ok(runs)
        }
        other => Err(format!("Tipo de crash dump {other} ainda não é lido.")),
    }
}

fn bugcheck_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x0A => "IRQL_NOT_LESS_OR_EQUAL",
        0x1A => "MEMORY_MANAGEMENT",
        0x3B => "SYSTEM_SERVICE_EXCEPTION",
        0x50 => "PAGE_FAULT_IN_NONPAGED_AREA",
        0x7E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        0xD1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        0xE2 => "MANUALLY_INITIATED_CRASH",
        0xEF => "CRITICAL_PROCESS_DIED",
        0x133 => "DPC_WATCHDOG_VIOLATION",
        0x161 => "LIVE_SYSTEM_DUMP",
        _ => return None,
    })
}

fn lime(file: &Shared, info: &mut MemoryInfo) -> Result<Vec<(u64, u64, u64)>, String> {
    info.format = "LiME (Linux)".into();
    let mut runs = Vec::new();
    let mut off = 0u64;
    while off + 32 <= file.len() && runs.len() < 4096 {
        let h = read_some(file.as_ref(), off, 32).map_err(|e| e.to_string())?;
        if u32le(&h, 0) != 0x4C69_4D45 {
            break;
        }
        let (start, end) = (u64le(&h, 8), u64le(&h, 16));
        let len = end.saturating_sub(start) + 1;
        runs.push((start, len, off + 32));
        off += 32 + len;
    }
    Ok(runs)
}

fn elf(file: &Shared, h: &[u8], info: &mut MemoryInfo) -> Result<Vec<(u64, u64, u64)>, String> {
    info.format = "Núcleo ELF (VirtualBox/QEMU)".into();
    if h[4] != 2 {
        return Err("Somente núcleos ELF de 64 bits são lidos.".into());
    }
    let (phoff, phent, phnum) = (u64le(h, 32), u16le(h, 54) as u64, u16le(h, 56) as u64);
    let table = read_some(file.as_ref(), phoff, (phent * phnum) as usize).map_err(|e| e.to_string())?;
    let mut runs = Vec::new();
    for i in 0..phnum as usize {
        let p = &table[i * phent as usize..];
        if u32le(p, 0) != 1 {
            continue;
        }
        let (offset, vaddr, paddr, filesz) = (u64le(p, 8), u64le(p, 16), u64le(p, 24), u64le(p, 32));
        runs.push((if paddr != 0 || vaddr == 0 { paddr } else { vaddr }, filesz, offset));
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forensics::io::Bytes;

    #[test]
    fn physical_runs_map_pages() {
        let mut data = vec![0u8; 3 * 4096];
        data[4096] = 7;
        data[8192 + 5] = 9;
        let p = Physical::new(Arc::new(Bytes(data)), vec![(0x10000, 4096, 4096), (0x20000, 4096, 8192)]);
        assert_eq!(p.page(0x10000).unwrap()[0], 7);
        assert!(p.page(0x0).is_none());
        let mut b = [0u8; 1];
        assert!(p.read(0x20005, &mut b));
        assert_eq!(b[0], 9);
    }
}
