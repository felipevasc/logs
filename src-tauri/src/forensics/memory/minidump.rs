//! Process minidumps (`.dmp` with `MDMP`): process identity, modules, threads,
//! open handles and the captured memory ranges (scanned for indicators).

use crate::forensics::io::{read_some, Shared};
use crate::forensics::util::{u16le, u32le, u64le, unix_iso, utf16};
use serde::Serialize;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Module {
    pub base: String,
    pub size: u64,
    pub name: String,
    pub timestamp: Option<String>,
    pub version: String,
    pub pdb: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Handle {
    pub kind: String,
    pub name: String,
}

pub struct Minidump {
    /// (virtual address, length, file offset)
    pub ranges: Vec<(u64, u64, u64)>,
    pub pid: Option<u32>,
    pub created: Option<String>,
    pub system: String,
    pub modules: Vec<Module>,
    pub handles: Vec<Handle>,
    pub threads: u32,
}

impl Minidump {
    pub fn open(file: Shared) -> Result<Self, String> {
        let h = read_some(file.as_ref(), 0, 32).map_err(|e| e.to_string())?;
        let count = u32le(&h, 8) as usize;
        let dir = u32le(&h, 12) as u64;
        let entries = read_some(file.as_ref(), dir, count.min(256) * 12).map_err(|e| e.to_string())?;
        let mut md = Minidump { ranges: Vec::new(), pid: None, created: None, system: String::new(), modules: Vec::new(), handles: Vec::new(), threads: 0 };
        let string = |rva: u32| -> String {
            let len = read_some(file.as_ref(), rva as u64, 4).map(|b| u32le(&b, 0)).unwrap_or(0).min(4096);
            read_some(file.as_ref(), rva as u64 + 4, len as usize).map(|b| utf16(&b)).unwrap_or_default()
        };
        for i in 0..count.min(256) {
            let e = &entries[i * 12..];
            let (kind, size, rva) = (u32le(e, 0), u32le(e, 4) as usize, u32le(e, 8) as u64);
            let data = read_some(file.as_ref(), rva, size.min(64 << 20)).map_err(|e| e.to_string())?;
            match kind {
                3 => md.threads = u32le(&data, 0),
                4 => {
                    let n = u32le(&data, 0) as usize;
                    for m in 0..n.min(4096) {
                        let r = &data[(4 + m * 108).min(data.len())..];
                        if r.len() < 108 {
                            break;
                        }
                        let vi = &r[24..76];
                        let version = if u32le(vi, 0) == 0xFEEF_04BD { format!("{}.{}.{}.{}", u32le(vi, 8) >> 16, u32le(vi, 8) & 0xffff, u32le(vi, 12) >> 16, u32le(vi, 12) & 0xffff) } else { String::new() };
                        let (cv_size, cv_rva) = (u32le(r, 76) as usize, u32le(r, 80) as u64);
                        let pdb = read_some(file.as_ref(), cv_rva, cv_size.min(1024)).ok().filter(|b| b.starts_with(b"RSDS")).map(|b| crate::forensics::util::asciiz(&b[24..])).unwrap_or_default();
                        md.modules.push(Module { base: format!("0x{:x}", u64le(r, 0)), size: u32le(r, 8) as u64, name: string(u32le(r, 20)), timestamp: unix_iso(u32le(r, 16) as i64), version, pdb });
                    }
                }
                5 => {
                    let n = u32le(&data, 0) as usize;
                    for m in 0..n.min(1 << 20) {
                        let d = &data[(4 + m * 16).min(data.len())..];
                        if d.len() < 16 {
                            break;
                        }
                        md.ranges.push((u64le(d, 0), u32le(d, 8) as u64, u32le(d, 12) as u64));
                    }
                }
                9 => {
                    let n = u64le(&data, 0) as usize;
                    let mut off = u64le(&data, 8);
                    for m in 0..n.min(1 << 20) {
                        let d = &data[(16 + m * 16).min(data.len())..];
                        if d.len() < 16 {
                            break;
                        }
                        let (va, len) = (u64le(d, 0), u64le(d, 8));
                        md.ranges.push((va, len, off));
                        off += len;
                    }
                }
                7 => {
                    let arch = match u16le(&data, 0) {
                        9 => "x64",
                        0 => "x86",
                        12 => "ARM64",
                        _ => "?",
                    };
                    md.system = format!("Windows {}.{} build {} · {arch}", u32le(&data, 8), u32le(&data, 12), u32le(&data, 16));
                }
                15 => {
                    let flags = u32le(&data, 4);
                    if flags & 1 != 0 {
                        md.pid = Some(u32le(&data, 8));
                    }
                    if flags & 2 != 0 {
                        md.created = unix_iso(u32le(&data, 12) as i64);
                    }
                }
                12 => {
                    let (hs, ds, n) = (u32le(&data, 0) as usize, u32le(&data, 4) as usize, u32le(&data, 8) as usize);
                    for i in 0..n.min(65536) {
                        let d = &data[(hs + i * ds).min(data.len())..];
                        if d.len() < 16 {
                            break;
                        }
                        let (tn, on) = (u32le(d, 8), u32le(d, 12));
                        if on == 0 {
                            continue;
                        }
                        let name = string(on);
                        if !name.is_empty() {
                            md.handles.push(Handle { kind: if tn == 0 { String::new() } else { string(tn) }, name });
                        }
                    }
                }
                _ => {}
            }
        }
        md.ranges.sort_by_key(|r| r.0);
        Ok(md)
    }

    pub fn memory_bytes(&self) -> u64 {
        self.ranges.iter().map(|r| r.1).sum()
    }

    pub fn details(&self) -> Vec<(String, String)> {
        let mut d = Vec::new();
        if let Some(p) = self.pid {
            d.push(("Processo (PID)".into(), p.to_string()));
        }
        if let Some(m) = self.modules.first() {
            d.push(("Executável".into(), m.name.clone()));
        }
        if let Some(t) = &self.created {
            d.push(("Processo iniciado em".into(), t.clone()));
        }
        if !self.system.is_empty() {
            d.push(("Sistema".into(), self.system.clone()));
        }
        d.push(("Módulos".into(), self.modules.len().to_string()));
        d.push(("Threads".into(), self.threads.to_string()));
        d.push(("Handles com nome".into(), self.handles.len().to_string()));
        d
    }

    /// The captured memory as file ranges, for the indicator scanner.
    pub fn file_ranges(&self) -> Vec<(u64, u64)> {
        self.ranges.iter().map(|r| (r.2, r.1)).collect()
    }
}
