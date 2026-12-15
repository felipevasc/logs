//! Windows x64 in physical memory, without symbols: the kernel page table and the
//! `_EPROCESS` layout are calibrated from the System process found in the image
//! itself; only fields that are stable across x64 builds are assumed
//! (KPROCESS.DirectoryTableBase at +0x28, PEB/RTL_USER_PROCESS_PARAMETERS/LDR).

use super::{MemoryInfo, Physical};
use crate::forensics::util::{filetime_iso, filetime_ms, u16le, u32le, u64le, utf16};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

const MASK: u64 = 0x000F_FFFF_FFFF_F000;
const KUSER: u64 = 0xFFFF_F780_0000_0000;

pub fn kernel_ptr(v: u64) -> bool {
    v >= 0xFFFF_8000_0000_0000 && v != u64::MAX
}
fn user_ptr(v: u64) -> bool {
    (0x10000..0x7FFF_FFFF_0000).contains(&v)
}

/// x64 4-level translation (large pages and transition PTEs included).
pub fn translate(mem: &Physical, dtb: u64, va: u64) -> Option<u64> {
    let e = |table: u64, index: u64| mem.u64((table & MASK) + index * 8);
    let pml4e = e(dtb, (va >> 39) & 0x1ff)?;
    if pml4e & 1 == 0 {
        return None;
    }
    let pdpte = e(pml4e, (va >> 30) & 0x1ff)?;
    if pdpte & 1 == 0 {
        return None;
    }
    if pdpte & 0x80 != 0 {
        return Some((pdpte & 0x000F_FFFF_C000_0000) + (va & 0x3FFF_FFFF));
    }
    let pde = e(pdpte, (va >> 21) & 0x1ff)?;
    if pde & 1 == 0 {
        return None;
    }
    if pde & 0x80 != 0 {
        return Some((pde & 0x000F_FFFF_FFE0_0000) + (va & 0x1F_FFFF));
    }
    let pte = e(pde, (va >> 12) & 0x1ff)?;
    // Windows keeps "transition" pages (bit 11 set, prototype bit 10 clear) in memory.
    if pte & 1 == 0 && !(pte & 0x800 != 0 && pte & 0x400 == 0 && pte & MASK != 0) {
        return None;
    }
    Some((pte & MASK) + (va & 0xfff))
}

pub fn read_va(mem: &Physical, dtb: u64, va: u64, len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut a = va;
    while out.len() < len {
        let p = translate(mem, dtb, a)?;
        let n = (4096 - (a & 0xfff) as usize).min(len - out.len());
        let mut b = vec![0u8; n];
        if !mem.read(p, &mut b) {
            return None;
        }
        out.extend(b);
        a += n as u64;
    }
    Some(out)
}

fn unicode_string(mem: &Physical, dtb: u64, at: &[u8], o: usize) -> Option<String> {
    let (len, max, buf) = (u16le(at, o) as usize, u16le(at, o + 2) as usize, u64le(at, o + 8));
    if len == 0 || len > max || len % 2 != 0 || len > 0x8000 || buf == 0 {
        return None;
    }
    read_va(mem, dtb, buf, len).map(|b| utf16(&b))
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Layout {
    pub name: u64,
    pub pid: u64,
    pub links: u64,
    pub ppid: Option<u64>,
    pub created: Option<u64>,
    pub peb: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LoadedModule {
    pub base: String,
    pub size: u64,
    pub path: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Region {
    pub start: String,
    pub size: u64,
    pub writable: bool,
    pub pe_header: bool,
    pub preview: String,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub name: String,
    pub created: Option<String>,
    pub exited: Option<String>,
    pub in_list: bool,
    pub image: String,
    pub command_line: String,
    pub directory: String,
    pub user: String,
    pub modules: Vec<LoadedModule>,
    pub regions: Vec<Region>,
    pub environment: Vec<(String, String)>,
    pub flags: Vec<String>,
    pub decoded: Option<String>,
    /// Physical offset of the EPROCESS (as psscan shows it).
    pub phys: u64,
    #[serde(skip)]
    pub dtb: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub system: Vec<(String, String)>,
    pub processes: Vec<Process>,
    pub kernel_modules: Vec<LoadedModule>,
    pub layout: Option<Layout>,
    pub notes: Vec<String>,
}

fn valid_name(b: &[u8]) -> Option<String> {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    let s = &b[..end];
    if s.is_empty() || !s[0].is_ascii_alphanumeric() || !s.iter().all(|&c| c.is_ascii_alphanumeric() || b" ._-+()~#$@!&{}[]".contains(&c)) || b[end..].iter().any(|&c| c != 0) {
        return None;
    }
    Some(String::from_utf8_lossy(s).into_owned())
}

/// Every occurrence of `needle` in the image, as physical addresses.
fn find_all(mem: &Physical, needle: &[u8], align: u64, limit: usize, mut keep: impl FnMut(u64) -> bool) -> Vec<u64> {
    let finder = memchr::memmem::Finder::new(needle);
    let mut out = Vec::new();
    for &(phys, len, file_off) in mem.runs() {
        let mut off = 0u64;
        while off < len && out.len() < limit {
            if crate::operations::check().is_err() {
                return out;
            }
            let n = (len - off).min(16 << 20) as usize;
            let Ok(chunk) = crate::forensics::io::read_some(mem.file().as_ref(), file_off + off, n + needle.len()) else { break };
            for p in finder.find_iter(&chunk[..chunk.len().min(n + needle.len())]) {
                let addr = phys + off + p as u64;
                if p < n && addr % align == 0 && keep(addr) {
                    out.push(addr);
                }
            }
            off += n as u64;
        }
    }
    out
}

struct Candidate {
    base: u64,
    dtb: u64,
    layout: Layout,
}

fn eprocess_at(mem: &Physical, base: u64, l: &Layout) -> Option<(String, u64, u64, u64)> {
    let mut b = vec![0u8; (l.name + 16) as usize];
    if !mem.read(base, &mut b) || b[0] != 3 {
        return None;
    }
    let dtb = u64le(&b, 0x28) & MASK;
    if dtb == 0 || dtb >= mem.max_address().max(1 << 30) * 4 {
        return None;
    }
    let name = valid_name(&b[l.name as usize..l.name as usize + 15])?;
    let pid = u64le(&b, l.pid as usize);
    if pid % 4 != 0 || pid > 1 << 24 {
        return None;
    }
    let flink = u64le(&b, l.links as usize);
    if !kernel_ptr(flink) && flink != 0 {
        return None;
    }
    Some((name, pid, dtb, flink))
}

/// Finds the System process and the offsets of its name, PID and process links.
fn calibrate(mem: &Physical, hint_dtb: Option<u64>) -> Option<Candidate> {
    let needle = b"System\0\0\0\0\0\0\0\0\0";
    let hits = find_all(mem, needle, 8, 4096, |_| true);
    for p in hits {
        let in_page = p & 0xfff;
        for name_off in (0x100..=in_page.min(0x900)).rev().step_by(8) {
            let base = p - name_off;
            let mut b = vec![0u8; name_off as usize + 16];
            if !mem.read(base, &mut b) || b[0] != 3 {
                continue;
            }
            let dtb = u64le(&b, 0x28) & MASK;
            if dtb == 0 || hint_dtb.map(|h| h != dtb).unwrap_or(false) {
                continue;
            }
            for pid_off in (0x80..name_off.saturating_sub(16)).step_by(8) {
                let o = pid_off as usize;
                if u64le(&b, o) != 4 || !kernel_ptr(u64le(&b, o + 8)) || !kernel_ptr(u64le(&b, o + 16)) {
                    continue;
                }
                let layout = Layout { name: name_off, pid: pid_off, links: pid_off + 8, ppid: None, created: None, peb: None };
                // Follow the list a few steps to make sure.
                let mut flink = u64le(&b, o + 8);
                let mut ok = 0;
                for _ in 0..6 {
                    let Some(phys) = translate(mem, dtb, flink) else { break };
                    let next = phys.wrapping_sub(layout.links);
                    match eprocess_at(mem, next, &layout) {
                        Some((_, _, _, f)) => {
                            ok += 1;
                            flink = f;
                        }
                        None => match mem.u64(phys) {
                            Some(f) if kernel_ptr(f) => flink = f,
                            _ => break,
                        },
                    }
                }
                if ok >= 3 {
                    return Some(Candidate { base, dtb, layout });
                }
            }
        }
    }
    None
}

pub fn analyze(mem: &Physical, info: &MemoryInfo) -> Result<Report, String> {
    let mut report = Report::default();
    crate::operations::report_progress("memória", "mem-calibrate", "Procurando o processo System", 0, 4, "etapas", 0);
    let Some(c) = calibrate(mem, info.dtb).or_else(|| info.dtb.and_then(|_| calibrate(mem, None))) else {
        report.notes.push("O processo System não foi encontrado: a memória pode não ser de um Windows x64, estar incompleta ou criptografada. A varredura de conteúdo continua disponível.".into());
        return Ok(report);
    };
    let kdtb = c.dtb;
    let mut layout = c.layout;
    // Walk the active process list from System.
    let mut list: Vec<(u64, String, u64, u64)> = Vec::new();
    let mut seen = HashSet::new();
    let start = eprocess_at(mem, c.base, &layout).ok_or("System inválido")?;
    list.push((c.base, start.0.clone(), start.1, start.2));
    seen.insert(c.base);
    let mut flink = start.3;
    for _ in 0..16384 {
        crate::operations::check()?;
        let Some(phys) = translate(mem, kdtb, flink) else { break };
        let base = phys.wrapping_sub(layout.links);
        if seen.contains(&base) {
            break;
        }
        match eprocess_at(mem, base, &layout) {
            Some((name, pid, dtb, f)) => {
                seen.insert(base);
                list.push((base, name, pid, dtb));
                flink = f;
            }
            None => match mem.u64(phys) {
                Some(f) if kernel_ptr(f) && f != flink => flink = f,
                _ => break,
            },
        }
    }
    crate::operations::report_progress("memória", "mem-calibrate", "Calibrando a estrutura dos processos", 1, 4, "etapas", list.len());
    let raw: Vec<Vec<u8>> = list.iter().map(|(b, ..)| {
        let mut v = vec![0u8; 0xC00];
        mem.read(*b, &mut v);
        v
    }).collect();
    let pids: HashSet<u64> = list.iter().map(|l| l.2).collect();
    // Parent PID: values that are other processes' PIDs.
    let mut best = (0usize, None);
    for off in ((layout.links + 16)..0xA00).step_by(8) {
        if off == layout.pid || (layout.name..layout.name + 16).contains(&off) {
            continue;
        }
        let values: Vec<u64> = raw.iter().map(|r| u64le(r, off as usize)).collect();
        let score = values.iter().zip(&list).filter(|(v, l)| **v != l.2 && pids.contains(v) && **v != 0).count();
        let bad = values.iter().filter(|v| **v != 0 && !pids.contains(v) && **v > 1 << 24).count();
        if score > best.0 && bad * 4 < values.len() {
            best = (score, Some(off));
        }
    }
    layout.ppid = best.1.filter(|_| best.0 * 3 >= list.len());
    // Creation time: plausible FILETIMEs, System the earliest.
    let mut best = (0usize, None);
    for off in (0x100..0xA00u64).step_by(8) {
        let values: Vec<u64> = raw.iter().map(|r| u64le(r, off as usize)).collect();
        let plausible = values.iter().filter(|&&v| filetime_ms(v).map(|ms| ms > 946_684_800_000).unwrap_or(false)).count();
        let system_first = values[0] > 0 && values.iter().filter(|&&v| v > 0).all(|&v| v >= values[0]);
        let distinct = values.iter().collect::<HashSet<_>>().len();
        if plausible * 10 >= values.len() * 8 && system_first && distinct * 2 > values.len() && plausible > best.0 {
            best = (plausible, Some(off));
        }
    }
    layout.created = best.1;
    // PEB: a user pointer whose process parameters hold a readable image path.
    let mut votes: HashMap<u64, usize> = HashMap::new();
    for (i, r) in raw.iter().enumerate().take(64) {
        for off in (0x100..0xA00u64).step_by(8) {
            let v = u64le(r, off as usize);
            if !user_ptr(v) || v & 0xfff != 0 {
                continue;
            }
            let dtb = list[i].3;
            let ok = read_va(mem, dtb, v + 0x20, 8).map(|p| u64le(&p, 0)).filter(|&p| user_ptr(p)).and_then(|params| read_va(mem, dtb, params, 0x80)).and_then(|pp| unicode_string(mem, dtb, &pp, 0x60)).map(|s| s.contains('\\')).unwrap_or(false);
            if ok {
                *votes.entry(off).or_default() += 1;
            }
        }
    }
    layout.peb = votes.into_iter().max_by_key(|(o, n)| (*n, std::cmp::Reverse(*o))).map(|(o, _)| o);
    report.layout = Some(layout);
    // Processes outside the list: pool allocations tagged "Proc".
    crate::operations::report_progress("memória", "mem-calibrate", "Procurando processos fora da lista", 2, 4, "etapas", list.len());
    let listed: HashSet<u64> = list.iter().map(|l| l.0).collect();
    let mut scanned: Vec<(u64, String, u64, u64)> = Vec::new();
    for tag in [b"Proc".as_slice(), b"Pro\xe3".as_slice()] {
        for p in find_all(mem, tag, 4, 200_000, |a| a % 16 == 4) {
            for delta in (0x0C..0x200u64).step_by(4) {
                let base = p + delta;
                if (base & 0xfff) + layout.name + 16 > 4096 || listed.contains(&base) {
                    continue;
                }
                if let Some((name, pid, dtb, _)) = eprocess_at(mem, base, &layout) {
                    if !scanned.iter().any(|s| s.0 == base) {
                        scanned.push((base, name, pid, dtb));
                    }
                    break;
                }
            }
        }
    }
    let mut processes = Vec::new();
    for (i, (base, name, pid, dtb)) in list.iter().chain(scanned.iter()).enumerate() {
        crate::operations::check()?;
        let in_list = i < list.len();
        let mut r = vec![0u8; 0xC00];
        mem.read(*base, &mut r);
        let mut p = Process { pid: *pid, name: name.clone(), in_list, phys: *base, dtb: *dtb, ..Default::default() };
        p.ppid = layout.ppid.map(|o| u64le(&r, o as usize));
        if let Some(o) = layout.created {
            p.created = filetime_iso(u64le(&r, o as usize));
            p.exited = filetime_iso(u64le(&r, o as usize + 8));
        }
        if let Some(o) = layout.peb {
            details(mem, &mut p, u64le(&r, o as usize));
        }
        processes.push(p);
    }
    crate::operations::report_progress("memória", "mem-calibrate", "Examinando os processos", 3, 4, "etapas", processes.len());
    judge(&mut processes);
    report.system = system_info(mem, kdtb, info);
    report.kernel_modules = info.module_head.map(|h| ldr_list(mem, kdtb, h, 1024)).unwrap_or_default();
    report.processes = processes;
    Ok(report)
}

fn ldr_list(mem: &Physical, dtb: u64, head: u64, limit: usize) -> Vec<LoadedModule> {
    let mut out = Vec::new();
    let mut cur = read_va(mem, dtb, head, 8).map(|b| u64le(&b, 0)).unwrap_or(0);
    let mut seen = HashSet::new();
    while cur != head && cur != 0 && out.len() < limit && seen.insert(cur) {
        let Some(e) = read_va(mem, dtb, cur, 0x68) else { break };
        let path = unicode_string(mem, dtb, &e, 0x48).or_else(|| unicode_string(mem, dtb, &e, 0x58)).unwrap_or_default();
        if !path.is_empty() {
            out.push(LoadedModule { base: format!("0x{:x}", u64le(&e, 0x30)), size: u32le(&e, 0x40) as u64, path });
        }
        cur = u64le(&e, 0);
    }
    out
}

fn details(mem: &Physical, p: &mut Process, peb: u64) {
    if !user_ptr(peb) {
        return;
    }
    let dtb = p.dtb;
    let Some(pb) = read_va(mem, dtb, peb, 0x40) else {
        p.flags.push("PEB fora da memória capturada".into());
        return;
    };
    let params = u64le(&pb, 0x20);
    if let Some(pp) = read_va(mem, dtb, params, 0x400).or_else(|| read_va(mem, dtb, params, 0xC0)) {
        p.image = unicode_string(mem, dtb, &pp, 0x60).unwrap_or_default();
        p.command_line = unicode_string(mem, dtb, &pp, 0x70).unwrap_or_default();
        p.directory = unicode_string(mem, dtb, &pp, 0x38).unwrap_or_default();
        let env = u64le(&pp, 0x80);
        let size = if pp.len() >= 0x3F8 { (u64le(&pp, 0x3F0) as usize).clamp(0, 64 << 10) } else { 0 };
        let size = if size == 0 { 16 << 10 } else { size };
        if user_ptr(env) {
            let mut raw = Vec::new();
            for page in 0..size.div_ceil(4096) {
                match read_va(mem, dtb, env + page as u64 * 4096, 4096.min(size - page * 4096)) {
                    Some(b) => raw.extend(b),
                    None => break,
                }
            }
            for var in utf16(&raw).split('\0') {
                if var.is_empty() {
                    break;
                }
                if let Some((k, v)) = var.split_once('=') {
                    if !k.is_empty() {
                        p.environment.push((k.to_string(), v.to_string()));
                    }
                }
            }
            let get = |k: &str| p.environment.iter().find(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v.clone());
            if let Some(u) = get("USERNAME") {
                p.user = match get("USERDOMAIN") {
                    Some(d) => format!("{d}\\{u}"),
                    None => u,
                };
            }
        }
    }
    let ldr = u64le(&pb, 0x18);
    if user_ptr(ldr) {
        p.modules = ldr_list(mem, dtb, ldr + 0x10, 1024);
    }
    p.regions = executable_regions(mem, dtb, &p.modules);
}

/// User pages that can run code but belong to no loaded module.
fn executable_regions(mem: &Physical, dtb: u64, modules: &[LoadedModule]) -> Vec<Region> {
    let ranges: Vec<(u64, u64)> = modules.iter().filter_map(|m| u64::from_str_radix(m.base.trim_start_matches("0x"), 16).ok().map(|b| (b, b + m.size))).collect();
    let inside = |va: u64| ranges.iter().any(|&(s, e)| va >= s && va < e);
    let mut pages: Vec<(u64, bool, u64)> = Vec::new();
    let table = |a: u64| -> Option<Vec<u8>> {
        let mut b = vec![0u8; 4096];
        mem.read(a & MASK, &mut b).then_some(b)
    };
    let Some(pml4) = table(dtb) else { return Vec::new() };
    'outer: for i in 0..256u64 {
        let e4 = u64le(&pml4, (i * 8) as usize);
        if e4 & 1 == 0 || e4 & 4 == 0 {
            continue;
        }
        let Some(pdpt) = table(e4) else { continue };
        for j in 0..512u64 {
            let e3 = u64le(&pdpt, (j * 8) as usize);
            if e3 & 1 == 0 || e3 & 4 == 0 || e3 & 0x80 != 0 || e3 >> 63 == 1 {
                continue;
            }
            let Some(pd) = table(e3) else { continue };
            for k in 0..512u64 {
                let e2 = u64le(&pd, (k * 8) as usize);
                if e2 & 1 == 0 || e2 & 4 == 0 || e2 >> 63 == 1 {
                    continue;
                }
                let base = (i << 39) | (j << 30) | (k << 21);
                if e2 & 0x80 != 0 {
                    if !inside(base) {
                        pages.push((base, e2 & 2 != 0, e2 & 0x000F_FFFF_FFE0_0000));
                    }
                    continue;
                }
                let Some(pt) = table(e2) else { continue };
                for l in 0..512u64 {
                    let e1 = u64le(&pt, (l * 8) as usize);
                    if e1 & 1 == 0 || e1 & 4 == 0 || e1 >> 63 == 1 {
                        continue;
                    }
                    let va = base | (l << 12);
                    if !inside(va) {
                        pages.push((va, e1 & 2 != 0 && e2 & 2 != 0 && e3 & 2 != 0, e1 & MASK));
                        if pages.len() > 20_000 {
                            break 'outer;
                        }
                    }
                }
            }
        }
    }
    let mut out: Vec<Region> = Vec::new();
    let mut i = 0;
    while i < pages.len() && out.len() < 64 {
        let (start, writable, phys) = pages[i];
        let mut end = start + 4096;
        let mut any_write = writable;
        while i + 1 < pages.len() && pages[i + 1].0 == end {
            any_write |= pages[i + 1].1;
            end += 4096;
            i += 1;
        }
        i += 1;
        let mut first = vec![0u8; 64];
        if !mem.read(phys, &mut first) || first.iter().all(|&b| b == 0) {
            continue;
        }
        out.push(Region { start: format!("0x{start:x}"), size: end - start, writable: any_write, pe_header: first.starts_with(b"MZ"), preview: crate::forensics::util::hex(&first[..32]) });
    }
    out
}

const JIT: [&str; 12] = ["chrome.exe", "msedge.exe", "firefox.exe", "powershell.exe", "pwsh.exe", "teams.exe", "code.exe", "slack.exe", "discord.exe", "java.exe", "javaw.exe", "node.exe"];

/// Parent/child, path and name anomalies that usually deserve a look.
fn judge(ps: &mut [Process]) {
    let by_pid: HashMap<u64, String> = ps.iter().filter(|p| p.in_list).map(|p| (p.pid, p.name.to_ascii_lowercase())).collect();
    let lsass = ps.iter().filter(|p| p.in_list && p.name.eq_ignore_ascii_case("lsass.exe")).count();
    let known = ["svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "smss.exe", "explorer.exe", "wininit.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "lsm.exe"];
    for p in ps.iter_mut() {
        let name = p.name.to_ascii_lowercase();
        let parent = p.ppid.and_then(|pp| by_pid.get(&pp).cloned()).unwrap_or_default();
        let image = p.image.to_ascii_lowercase();
        let expected_parent = match name.as_str() {
            "svchost.exe" | "spoolsv.exe" => Some("services.exe"),
            "services.exe" | "lsass.exe" | "lsm.exe" => Some("wininit.exe"),
            "taskhostw.exe" => Some("svchost.exe"),
            _ => None,
        };
        if let (Some(exp), false) = (expected_parent, parent.is_empty()) {
            if parent != exp {
                p.flags.push(format!("Processo pai inesperado ({parent}; o normal é {exp})"));
            }
        }
        if name == "lsass.exe" && lsass > 1 {
            p.flags.push("Mais de um lsass.exe em execução".into());
        }
        if known.contains(&name.as_str()) && !image.is_empty() && !image.contains("\\windows\\system32\\") && !image.contains("\\windows\\syswow64\\") && name != "explorer.exe" {
            p.flags.push(format!("{} fora de System32: {}", p.name, p.image));
        }
        if !known.contains(&name.as_str()) {
            if let Some(k) = known.iter().find(|k| close(&name, k)) {
                p.flags.push(format!("Nome parecido com {k}"));
            }
        }
        if ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\", "\\$recycle.bin\\"].iter().any(|d| image.contains(d)) {
            p.flags.push("Executando de pasta de usuário ou temporária".into());
        }
        if matches!(name.as_str(), "cmd.exe" | "powershell.exe" | "pwsh.exe" | "wscript.exe" | "cscript.exe" | "mshta.exe" | "rundll32.exe" | "regsvr32.exe") && ["winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "w3wp.exe", "sqlservr.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "java.exe", "acrord32.exe"].contains(&parent.as_str()) {
            p.flags.push(format!("Interpretador aberto por {parent}"));
        }
        if let Some(reason) = crate::forensics::findings::suspicious_command(&p.command_line) {
            if name.contains("powershell") || name.contains("cmd") || reason.contains("codificado") || reason.contains("download") {
                p.flags.push(format!("Linha de comando: {reason}"));
            }
        }
        p.decoded = decode_powershell(&p.command_line);
        if !p.in_list {
            p.flags.push(if p.exited.is_some() { "Encerrado (resto na memória)".into() } else { "Fora da lista de processos ativos (possível ocultação)".into() });
        }
        if !p.regions.is_empty() {
            let pe = p.regions.iter().filter(|r| r.pe_header).count();
            let rwx = p.regions.iter().filter(|r| r.writable).count();
            let jit = JIT.contains(&name.as_str());
            if pe > 0 {
                p.flags.push(format!("{pe} região(ões) executável(is) com cabeçalho PE fora dos módulos carregados{}", if jit { " (processo com JIT)" } else { "" }));
            } else if rwx > 0 && !jit {
                p.flags.push(format!("{rwx} região(ões) gravável(is) e executável(is) fora dos módulos"));
            }
        }
    }
}

fn close(a: &str, b: &str) -> bool {
    if a == b || a.len().abs_diff(b.len()) > 1 || a.len() < 6 {
        return false;
    }
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        d[i][0] = i;
    }
    for j in 0..=b.len() {
        d[0][j] = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = (a[i - 1] != b[j - 1]) as usize;
            d[i][j] = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
            }
        }
    }
    d[a.len()][b.len()] == 1
}

/// `powershell -enc <base64>` → the decoded script.
pub fn decode_powershell(cmd: &str) -> Option<String> {
    use base64::Engine;
    let lower = cmd.to_ascii_lowercase();
    let words: Vec<&str> = cmd.split_whitespace().collect();
    let lw: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    if !lower.contains("powershell") && !lower.contains("pwsh") {
        return None;
    }
    let i = lw.iter().position(|w| w.starts_with('-') && w.len() >= 2 && "-encodedcommand".starts_with(w.as_str()) && w.len() >= 2 && (w.starts_with("-e") || w.starts_with("-ec")))?;
    let b64 = words.get(i + 1)?.trim_matches(['"', '\'']);
    let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    let text = utf16(&bytes);
    (!text.trim().is_empty()).then_some(text)
}

fn system_info(mem: &Physical, dtb: u64, info: &MemoryInfo) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some(k) = read_va(mem, dtb, KUSER, 0x400) else {
        return out;
    };
    let build = u32le(&k, 0x260) & 0xFFFF;
    let (major, minor) = (u32le(&k, 0x26C), u32le(&k, 0x270));
    if major >= 5 && major <= 10 {
        let name = match (major, minor, build) {
            (10, 0, b) if b >= 22000 => "Windows 11 / Server 2022+",
            (10, 0, _) => "Windows 10 / Server 2016–2019",
            (6, 3, _) => "Windows 8.1 / Server 2012 R2",
            (6, 2, _) => "Windows 8 / Server 2012",
            (6, 1, _) => "Windows 7 / Server 2008 R2",
            _ => "Windows",
        };
        out.push(("Sistema".into(), format!("{name} (build {build})")));
    }
    let product = match u32le(&k, 0x264) {
        1 => "Estação de trabalho",
        2 => "Controlador de domínio",
        3 => "Servidor",
        _ => "",
    };
    if !product.is_empty() {
        out.push(("Tipo".into(), product.into()));
    }
    let time = (u32le(&k, 0x18) as u64) << 32 | u32le(&k, 0x14) as u64;
    if let Some(t) = filetime_iso(time) {
        out.push(("Memória capturada em".into(), t));
    }
    let bias = ((u32le(&k, 0x24) as u64) << 32 | u32le(&k, 0x20) as u64) as i64;
    out.push(("Fuso da máquina".into(), format!("UTC{:+}", -(bias as f64) / 36_000_000_000.0)));
    let root = crate::forensics::util::utf16z(&k[0x30..0x30 + 520.min(k.len() - 0x30)]);
    if !root.is_empty() {
        out.push(("Pasta do Windows".into(), root));
    }
    let _ = info;
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::forensics::io::Bytes;
    use std::sync::Arc;

    /// A tiny x64 machine: page tables, KUSER_SHARED_DATA and processes laid out like Windows 10.
    pub struct Builder {
        pub mem: Vec<u8>,
        next_table: u64,
        pub dtb: u64,
    }

    impl Builder {
        pub fn new(size: usize) -> Self {
            let mut b = Builder { mem: vec![0u8; size], next_table: 0x100000, dtb: 0 };
            b.dtb = b.alloc();
            b
        }
        fn alloc(&mut self) -> u64 {
            let a = self.next_table;
            self.next_table += 4096;
            a
        }
        fn q(&self, a: u64) -> u64 {
            u64le(&self.mem, a as usize)
        }
        fn set(&mut self, a: u64, v: u64) {
            self.mem[a as usize..a as usize + 8].copy_from_slice(&v.to_le_bytes());
        }
        pub fn map(&mut self, dtb: u64, va: u64, phys: u64, user: bool, exec: bool) {
            let flags = 1 | 2 | if user { 4 } else { 0 };
            let mut table = dtb;
            for shift in [39u64, 30, 21] {
                let slot = table + ((va >> shift) & 0x1ff) * 8;
                if self.q(slot) & 1 == 0 {
                    let t = self.alloc();
                    self.set(slot, t | flags);
                }
                table = self.q(slot) & MASK;
            }
            let nx = if exec { 0 } else { 1u64 << 63 };
            self.set(table + ((va >> 12) & 0x1ff) * 8, (phys & MASK) | flags | nx);
        }
        pub fn write(&mut self, a: u64, data: &[u8]) {
            self.mem[a as usize..a as usize + data.len()].copy_from_slice(data);
        }
    }

    pub fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    pub const LAYOUT: (u64, u64, u64, u64, u64, u64) = (0x5a8, 0x440, 0x448, 0x540, 0x468, 0x550);

    /// A small Windows 10-like memory image: four listed processes (one with an
    /// encoded PowerShell command and an injected PE), a terminated one in pool memory.
    pub fn synthetic_memory() -> Vec<u8> {
        let (name, pid, links, ppid, created, peb) = LAYOUT;
        let mut b = Builder::new(8 << 20);
        let kdtb = b.dtb;
        // Kernel VAs of four EPROCESS structures, each in its own page with a "Proc" pool tag.
        let procs = [("System", 4u64, 0u64), ("smss.exe", 300, 4), ("powershell.exe", 1200, 300), ("scvhost.exe", 2000, 300)];
        let head_va = 0xFFFF_F800_0010_0000u64;
        let head_phys = 0x30_0000u64;
        b.map(kdtb, head_va, head_phys, false, false);
        let mut vas = Vec::new();
        for (i, (n, p, parent)) in procs.iter().enumerate() {
            let phys = 0x40_0000 + i as u64 * 0x1000;
            let va = 0xFFFF_A000_0000_0000 + i as u64 * 0x1000;
            b.map(kdtb, va, phys, false, false);
            let base = phys + 0x80;
            b.write(phys + 0x14, b"Proc");
            b.mem[base as usize] = 3;
            let pdtb = if i == 0 { kdtb } else { b.alloc() };
            if i > 0 {
                // processes share the kernel half
                let k = b.q(kdtb + 0x1ff * 8);
                b.set(pdtb + 0x1ff * 8, k);
                let k2 = b.q(kdtb + ((0xFFFF_A000_0000_0000u64 >> 39) & 0x1ff) * 8);
                b.set(pdtb + ((0xFFFF_A000_0000_0000u64 >> 39) & 0x1ff) * 8, k2);
            }
            b.set(base + 0x28, pdtb);
            b.set(base + pid, *p);
            b.set(base + ppid, *parent);
            b.set(base + created, 133_000_000_000_000_000 + i as u64 * 10_000_000);
            let mut nm = [0u8; 15];
            nm[..n.len().min(15)].copy_from_slice(&n.as_bytes()[..n.len().min(15)]);
            b.write(base + name, &nm);
            vas.push((va + 0x80, base, pdtb));
        }
        // Circular list: head → System → … → last → head
        let n = vas.len();
        for i in 0..n {
            let next = if i + 1 < n { vas[i + 1].0 + links } else { head_va };
            let prev = if i == 0 { head_va } else { vas[i - 1].0 + links };
            b.set(vas[i].1 + links, next);
            b.set(vas[i].1 + links + 8, prev);
        }
        b.set(head_phys, vas[0].0 + links);
        b.set(head_phys + 8, vas[n - 1].0 + links);
        // PEB of powershell with an encoded command and an injected PE region.
        let (ps_base, ps_dtb) = (vas[2].1, vas[2].2);
        let (peb_va, params_va, strings_va) = (0x7FF6_0000_0000u64, 0x1_0000_0000u64, 0x1_0000_1000u64);
        b.map(ps_dtb, peb_va, 0x60_0000, true, false);
        b.map(ps_dtb, params_va, 0x60_1000, true, false);
        b.map(ps_dtb, strings_va, 0x60_2000, true, false);
        b.set(ps_base + peb, peb_va);
        b.set(0x60_0000 + 0x20, params_va);
        let cmd = wide("powershell.exe -nop -enc dwBoAG8AYQBtAGkA");
        let img = wide("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        b.write(0x60_2000, &img);
        b.write(0x60_2400, &cmd);
        for (off, len, va) in [(0x60u64, img.len(), strings_va), (0x70, cmd.len(), strings_va + 0x400)] {
            b.write(0x60_1000 + off, &(len as u16).to_le_bytes());
            b.write(0x60_1000 + off + 2, &(len as u16 + 2).to_le_bytes());
            b.set(0x60_1000 + off + 8, va);
        }
        b.map(ps_dtb, 0x2000_0000, 0x61_0000, true, true);
        b.write(0x61_0000, b"MZ\x90\x00 injected");
        // KUSER_SHARED_DATA
        b.map(kdtb, KUSER, 0x62_0000, false, false);
        b.write(0x62_0000 + 0x260, &19045u32.to_le_bytes());
        b.write(0x62_0000 + 0x26C, &10u32.to_le_bytes());
        b.write(0x62_0000 + 0x264, &1u32.to_le_bytes());
        b.write(0x62_0000 + 0x14, &((133_500_000_000_000_000u64 & 0xffff_ffff) as u32).to_le_bytes());
        b.write(0x62_0000 + 0x18, &((133_500_000_000_000_000u64 >> 32) as u32).to_le_bytes());
        // A terminated process left in pool memory, not in the list.
        let gone = 0x50_0000u64;
        b.write(gone + 0x14, b"Proc");
        b.mem[(gone + 0x80) as usize] = 3;
        b.set(gone + 0x80 + 0x28, kdtb);
        b.set(gone + 0x80 + pid, 6664);
        b.write(gone + 0x80 + name, b"evil.exe\0\0\0\0\0\0\0");
        b.set(gone + 0x80 + created, 133_100_000_000_000_000);
        b.set(gone + 0x80 + created + 8, 133_200_000_000_000_000);
        b.mem
    }

    #[test]
    fn processes_are_found_without_symbols() {
        let (name, pid, links, ppid, created, peb) = LAYOUT;
        let image = synthetic_memory();
        let mem = Physical::new(Arc::new(Bytes(image.clone())), vec![(0, image.len() as u64, 0)]);
        let report = analyze(&mem, &MemoryInfo::default()).unwrap();
        let l = report.layout.unwrap();
        assert_eq!((l.name, l.pid, l.links, l.ppid, l.created, l.peb), (name, pid, links, Some(ppid), Some(created), Some(peb)));
        let names: Vec<&str> = report.processes.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(&names[..4], &["System", "smss.exe", "powershell.exe", "scvhost.exe"]);
        let ps = &report.processes[2];
        assert_eq!(ps.decoded.as_deref(), Some("whoami"));
        assert!(ps.image.ends_with("powershell.exe"));
        assert!(ps.regions.iter().any(|r| r.pe_header));
        assert!(report.processes[3].flags.iter().any(|f| f.contains("svchost")));
        let evil = report.processes.iter().find(|p| p.name == "evil.exe").expect("processo encerrado encontrado");
        assert!(!evil.in_list && evil.exited.is_some());
        assert!(report.system.iter().any(|(k, v)| k == "Sistema" && v.contains("19045")));
    }
}
