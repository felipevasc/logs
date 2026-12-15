//! Partition tables (MBR with extended partitions, GPT, LVM2 linear volumes)
//! and recognition of what each volume holds.

use super::io::{read_some, Concat, Shared, Slice};
use super::util::{asciiz, filetime_iso, guid, u16le, u32le, u64le, utf16z};
use serde::Serialize;
use std::sync::Arc;

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Volume {
    pub index: usize,
    pub start: u64,
    pub size: u64,
    pub scheme: String,
    pub partition: String,
    pub type_id: String,
    pub filesystem: String,
    pub readable: bool,
    pub label: String,
    pub note: Option<String>,
    pub shadow_copies: Vec<ShadowCopy>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ShadowCopy {
    pub created: Option<String>,
    pub store: String,
}

/// A volume and the bytes that make it (a slice of the disk or an LVM mapping).
pub struct Mapped {
    pub volume: Volume,
    pub source: Shared,
}

pub fn scan(disk: &Shared) -> Vec<Mapped> {
    let mut out = Vec::new();
    let len = disk.len();
    let head = read_some(disk.as_ref(), 0, 8192).unwrap_or_default();
    // A volume without a partition table (a partition image, a USB stick formatted whole).
    // An AD1 logical image is one tree of collected items, without partitions.
    if head.starts_with(super::container::ad1::LOGICAL) {
        push(&mut out, disk.clone(), 0, len, "Imagem lógica", "Itens coletados (FTK)", "");
        return out;
    }
    if !identify(disk).0.is_empty() && !is_gpt(&head, 512) && !is_gpt(&head, 4096) {
        push(&mut out, disk.clone(), 0, len, "Sem tabela", "Volume inteiro", "");
        return out;
    }
    let sector = if is_gpt(&head, 512) { Some(512) } else if is_gpt(&head, 4096) { Some(4096) } else { None };
    if let Some(sector) = sector {
        gpt(disk, sector, &mut out);
    } else if u16le(&head, 510) == 0xAA55 {
        mbr(disk, &mut out);
    }
    if out.is_empty() && len > 0 {
        push(&mut out, disk.clone(), 0, len, "Sem tabela", "Mídia inteira", "");
    }
    // Linux LVM physical volumes expose their logical volumes as more volumes.
    let mut extra = Vec::new();
    for m in &out {
        if m.volume.filesystem == "LVM2" {
            for (name, src) in lvm_volumes(&m.source) {
                let size = src.len();
                extra.push((src, name, size, m.volume.start));
            }
        }
    }
    for (src, name, size, start) in extra {
        push(&mut out, src, start, size, "LVM", &format!("Volume lógico {name}"), "");
    }
    for (i, m) in out.iter_mut().enumerate() {
        m.volume.index = i;
    }
    out
}

fn push(out: &mut Vec<Mapped>, source: Shared, start: u64, size: u64, scheme: &str, partition: &str, type_id: &str) {
    let (filesystem, label, note) = identify(&source);
    let readable = matches!(filesystem.as_str(), "NTFS" | "FAT12" | "FAT16" | "FAT32" | "exFAT" | "ext2" | "ext3" | "ext4" | "AD1");
    let shadow_copies = if filesystem == "NTFS" { shadow_copies(&source) } else { Vec::new() };
    out.push(Mapped {
        volume: Volume {
            index: 0,
            start,
            size,
            scheme: scheme.into(),
            partition: partition.into(),
            type_id: type_id.into(),
            filesystem: if filesystem.is_empty() { "Não reconhecido".into() } else { filesystem },
            readable,
            label,
            note,
            shadow_copies,
        },
        source,
    });
}

fn is_gpt(head: &[u8], sector: usize) -> bool {
    head.get(sector..sector + 8) == Some(b"EFI PART")
}

fn gpt(disk: &Shared, sector: u64, out: &mut Vec<Mapped>) {
    let h = read_some(disk.as_ref(), sector, 512).unwrap_or_default();
    let entries_at = u64le(&h, 72) * sector;
    let count = (u32le(&h, 80) as usize).min(1024);
    let size = (u32le(&h, 84) as usize).clamp(128, 4096);
    let table = read_some(disk.as_ref(), entries_at, count * size).unwrap_or_default();
    for i in 0..count {
        let Some(e) = table.get(i * size..i * size + 128) else { break };
        if e[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64le(e, 32);
        let last = u64le(e, 40);
        if last < first {
            continue;
        }
        let type_id = guid(&e[..16]);
        let name = utf16z(&e[56..128]);
        let kind = gpt_type(&type_id);
        let label = match (name.is_empty(), kind) {
            (true, k) => k.to_string(),
            (false, "") => name,
            (false, k) => format!("{name} · {k}"),
        };
        let start = first * sector;
        let len = (last - first + 1) * sector;
        push(out, Arc::new(Slice::new(disk.clone(), start, len)), start, len, "GPT", &label, &type_id);
    }
}

fn gpt_type(id: &str) -> &'static str {
    match id {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "Partição de sistema EFI",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Dados básicos (Windows)",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Reservada da Microsoft",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Recuperação do Windows",
        "5808C8AA-7E8F-42E0-85D2-E1E90434CFB3" => "Metadados LDM (disco dinâmico)",
        "AF9B60A0-1431-4F62-BC68-3311714A69AD" => "Dados LDM (disco dinâmico)",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Sistema de arquivos Linux",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Swap Linux",
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "LVM Linux",
        "A19D880F-05FC-4D3B-A006-743F0F84911E" => "RAID Linux",
        "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709" => "Raiz Linux (x86-64)",
        "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" => "Home Linux",
        "21686148-6449-6E6F-744E-656564454649" => "Inicialização BIOS",
        "48465300-0000-11AA-AA11-00306543ECAC" => "HFS+ (macOS)",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "APFS (macOS)",
        _ => "",
    }
}

fn mbr(disk: &Shared, out: &mut Vec<Mapped>) {
    let m = read_some(disk.as_ref(), 0, 512).unwrap_or_default();
    for i in 0..4 {
        let e = &m[446 + i * 16..462 + i * 16];
        let kind = e[4];
        let start = u32le(e, 8) as u64 * 512;
        let len = u32le(e, 12) as u64 * 512;
        if kind == 0 || len == 0 {
            continue;
        }
        if matches!(kind, 0x05 | 0x0F | 0x85) {
            extended(disk, start, out);
            continue;
        }
        if kind == 0xEE {
            continue;
        }
        push(out, Arc::new(Slice::new(disk.clone(), start, len)), start, len, "MBR", mbr_type(kind), &format!("0x{kind:02X}"));
    }
}

fn extended(disk: &Shared, base: u64, out: &mut Vec<Mapped>) {
    let mut ebr = base;
    for _ in 0..128 {
        let m = read_some(disk.as_ref(), ebr, 512).unwrap_or_default();
        if u16le(&m, 510) != 0xAA55 {
            break;
        }
        let e = &m[446..462];
        let (kind, start, len) = (e[4], ebr + u32le(e, 8) as u64 * 512, u32le(e, 12) as u64 * 512);
        if kind != 0 && len > 0 {
            push(out, Arc::new(Slice::new(disk.clone(), start, len)), start, len, "MBR (lógica)", mbr_type(kind), &format!("0x{kind:02X}"));
        }
        let next = &m[462..478];
        if next[4] == 0 || u32le(next, 8) == 0 {
            break;
        }
        ebr = base + u32le(next, 8) as u64 * 512;
    }
}

fn mbr_type(kind: u8) -> &'static str {
    match kind {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x07 => "NTFS/exFAT",
        0x0B | 0x0C => "FAT32",
        0x11 | 0x14 | 0x16 | 0x17 | 0x1B | 0x1C | 0x1E => "Oculta",
        0x27 => "Recuperação do Windows",
        0x42 => "Disco dinâmico (LDM)",
        0x82 => "Swap Linux",
        0x83 => "Linux",
        0x8E => "LVM Linux",
        0xA5 => "FreeBSD",
        0xAF => "HFS+ (macOS)",
        0xEF => "Sistema EFI",
        0xFD => "RAID Linux",
        _ => "Partição",
    }
}

/// File system (or container) at the start of a volume: (name, label, note).
pub fn identify(v: &Shared) -> (String, String, Option<String>) {
    let b = read_some(v.as_ref(), 0, 0x11000).unwrap_or_default();
    let at = |o: usize, sig: &[u8]| b.get(o..o + sig.len()) == Some(sig);
    if at(3, b"NTFS    ") {
        return ("NTFS".into(), String::new(), None);
    }
    if at(0, super::container::ad1::LOGICAL) && b.len() >= 0x5C {
        let (at, len) = (u64le(&b, 0x34) as usize, (u32le(&b, 0x2C) as usize).min(4096));
        let label = b.get(at..at + len).map(super::fs::ad1::text).unwrap_or_default();
        return ("AD1".into(), label, None);
    }
    if at(3, b"-FVE-FS-") || at(3, b"MSWIN4.1") && at(0x1A8, b"-FVE-FS-") {
        return ("BitLocker".into(), String::new(), Some("Volume criptografado com BitLocker: o conteúdo só pode ser lido com a chave de recuperação, fora desta ferramenta (ex.: dislocker/bdemount) e depois aberto como imagem bruta.".into()));
    }
    if at(3, b"EXFAT   ") {
        return ("exFAT".into(), String::new(), None);
    }
    if at(3, b"ReFS\0\0\0\0") {
        return ("ReFS".into(), String::new(), Some("ReFS ainda não é lido.".into()));
    }
    if u16le(&b, 510) == 0xAA55 && (at(82, b"FAT32") || at(54, b"FAT1") || at(54, b"FAT ")) {
        let fat32 = at(82, b"FAT32");
        let label = asciiz(&b[if fat32 { 71 } else { 43 }..if fat32 { 82 } else { 54 }]);
        let name = if fat32 {
            "FAT32"
        } else {
            // FAT12 vs FAT16 is decided by the cluster count, like the driver does.
            let (bps, spc, reserved, fats, roots, total16, spf, total32) = (u16le(&b, 11) as u64, b[13] as u64, u16le(&b, 14) as u64, b[16] as u64, u16le(&b, 17) as u64, u16le(&b, 19) as u64, u16le(&b, 22) as u64, u32le(&b, 32) as u64);
            let total = if total16 > 0 { total16 } else { total32 };
            let root_sectors = (roots * 32).div_ceil(bps.max(1));
            let clusters = total.saturating_sub(reserved + fats * spf + root_sectors) / spc.max(1);
            if clusters < 4085 { "FAT12" } else { "FAT16" }
        };
        return (name.into(), if label == "NO NAME" { String::new() } else { label }, None);
    }
    if u16le(&b, 1024 + 56) == 0xEF53 {
        let sb = &b[1024..];
        let incompat = u32le(sb, 96);
        let compat = u32le(sb, 92);
        let name = if incompat & (0x40 | 0x80 | 0x200) != 0 { "ext4" } else if compat & 0x4 != 0 { "ext3" } else { "ext2" };
        return (name.into(), asciiz(&sb[120..136]), None);
    }
    if at(0, b"LUKS\xba\xbe") {
        return ("LUKS".into(), String::new(), Some("Volume criptografado com LUKS: abra-o com a senha fora desta ferramenta (cryptsetup) e use a imagem decifrada.".into()));
    }
    if at(512, b"LABELONE") || at(0, b"LABELONE") {
        return ("LVM2".into(), String::new(), Some("Volume físico LVM: os volumes lógicos lineares aparecem logo abaixo.".into()));
    }
    if at(4086, b"SWAPSPACE2") || at(4086, b"SWAP-SPACE") {
        return ("Swap Linux".into(), String::new(), Some("Área de troca: pode conter trechos de memória; use a recuperação de dados para procurar registros.".into()));
    }
    if at(0, b"XFSB") {
        return ("XFS".into(), asciiz(&b[108..120]), Some("XFS ainda não é navegado; a recuperação no espaço bruto funciona.".into()));
    }
    if at(0x10040, b"_BHRfS_M") {
        return ("Btrfs".into(), String::new(), Some("Btrfs ainda não é navegado; a recuperação no espaço bruto funciona.".into()));
    }
    if at(32, b"NXSB") {
        return ("APFS".into(), String::new(), Some("APFS ainda não é navegado.".into()));
    }
    if at(1024, b"H+") || at(1024, b"HX") {
        return ("HFS+".into(), String::new(), Some("HFS+ ainda não é navegado.".into()));
    }
    if at(0x8001, b"CD001") {
        return ("ISO 9660".into(), asciiz(&b[0x8028..0x8048]), Some("Imagem de CD/DVD; ainda não é navegada.".into()));
    }
    (String::new(), String::new(), None)
}

/// Volume Shadow Copy snapshots listed in the catalog (not read, only reported).
fn shadow_copies(v: &Shared) -> Vec<ShadowCopy> {
    const VSS: [u8; 16] = [0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52];
    let h = read_some(v.as_ref(), 0x1E00, 128).unwrap_or_default();
    if h.get(..16) != Some(&VSS[..]) {
        return Vec::new();
    }
    let mut catalog = u64le(&h, 48);
    let mut out = Vec::new();
    for _ in 0..64 {
        if catalog == 0 || catalog >= v.len() {
            break;
        }
        let block = read_some(v.as_ref(), catalog, 16384).unwrap_or_default();
        if block.get(..16) != Some(&VSS[..]) {
            break;
        }
        for i in 0..127 {
            let e = &block[128 + i * 128..256 + i * 128];
            if u64le(e, 0) == 2 {
                out.push(ShadowCopy { created: filetime_iso(u64le(e, 48)), store: guid(&e[16..32]) });
            }
        }
        catalog = u64le(&block, 40);
    }
    out
}

// ------------------------------------------------------------------ LVM2

fn lvm_volumes(pv: &Shared) -> Vec<(String, Shared)> {
    let label_at = [512u64, 0].into_iter().find(|&o| read_some(pv.as_ref(), o, 8).map(|b| b == b"LABELONE").unwrap_or(false));
    let Some(label_at) = label_at else { return Vec::new() };
    let label = read_some(pv.as_ref(), label_at, 512).unwrap_or_default();
    let header = label_at + u32le(&label, 20) as u64;
    let h = read_some(pv.as_ref(), header, 512).unwrap_or_default();
    // pv header: uuid[32], size u64, data areas (offset,size)… 0,0, metadata areas … 0,0
    let mut p = 40;
    while p + 16 <= h.len() && u64le(&h, p) != 0 {
        p += 16;
    }
    p += 16;
    let mda_at = u64le(&h, p);
    if mda_at == 0 {
        return Vec::new();
    }
    let mda = read_some(pv.as_ref(), mda_at, 512).unwrap_or_default();
    if mda.get(4..20) != Some(b" LVM2 x[5A%r0N*>") {
        return Vec::new();
    }
    let (text_at, text_len) = (u64le(&mda, 40), u64le(&mda, 48));
    let text = read_some(pv.as_ref(), mda_at + text_at, text_len.min(4 << 20) as usize).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let tree = lvm_parse(&text);
    let Some(Node::Block(vg)) = tree.into_iter().find_map(|(_, n)| matches!(n, Node::Block(_)).then_some(n)) else { return Vec::new() };
    let num = |b: &[(String, Node)], k: &str| b.iter().find_map(|(n, v)| if n == k { if let Node::Value(s) = v { s.parse::<u64>().ok() } else { None } } else { None });
    let extent = num(&vg, "extent_size").unwrap_or(0) * 512;
    let pe_start = vg.iter().find(|(k, _)| k == "physical_volumes").and_then(|(_, n)| if let Node::Block(pvs) = n { pvs.first().and_then(|(_, p)| if let Node::Block(p) = p { num(p, "pe_start") } else { None }) } else { None }).unwrap_or(0) * 512;
    let pv_names: Vec<String> = vg.iter().find(|(k, _)| k == "physical_volumes").and_then(|(_, n)| if let Node::Block(p) = n { Some(p.iter().map(|(k, _)| k.clone()).collect()) } else { None }).unwrap_or_default();
    if extent == 0 || pv_names.len() != 1 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Some((_, Node::Block(lvs))) = vg.iter().find(|(k, _)| k == "logical_volumes") else { return Vec::new() };
    for (name, lv) in lvs {
        let Node::Block(lv) = lv else { continue };
        let mut segments: Vec<(u64, u64, u64)> = Vec::new();
        let mut linear = true;
        for (k, seg) in lv {
            let Node::Block(seg) = seg else { continue };
            if !k.starts_with("segment") {
                continue;
            }
            let ty = seg.iter().find_map(|(n, v)| if n == "type" { if let Node::Value(s) = v { Some(s.clone()) } else { None } } else { None }).unwrap_or_default();
            let stripes = num(seg, "stripe_count").unwrap_or(1);
            let pe = seg.iter().find_map(|(n, v)| if n == "stripes" { if let Node::List(l) = v { l.get(1).and_then(|s| s.parse::<u64>().ok()) } else { None } } else { None });
            match (ty.as_str(), stripes, pe) {
                ("striped", 1, Some(pe)) => segments.push((num(seg, "start_extent").unwrap_or(0), num(seg, "extent_count").unwrap_or(0), pe)),
                _ => linear = false,
            }
        }
        if !linear || segments.is_empty() {
            continue;
        }
        segments.sort();
        let parts: Vec<Shared> = segments.iter().map(|&(_, count, pe)| Arc::new(Slice::new(pv.clone(), pe_start + pe * extent, count * extent)) as Shared).collect();
        out.push((name.clone(), if parts.len() == 1 { parts.into_iter().next().unwrap() } else { Arc::new(Concat::new(parts)) as Shared }));
    }
    out
}

#[derive(Debug)]
enum Node {
    Value(String),
    List(Vec<String>),
    Block(Vec<(String, Node)>),
}

/// The LVM2 text metadata (`name { key = value  list = [ "a", 1 ] }`).
fn lvm_parse(text: &str) -> Vec<(String, Node)> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            '#' => {
                while chars.next().is_some_and(|c| c != '\n') {}
            }
            c if c.is_whitespace() || c == ',' => {
                chars.next();
            }
            '{' | '}' | '[' | ']' | '=' => {
                tokens.push(c.to_string());
                chars.next();
            }
            '"' => {
                chars.next();
                let mut s = String::new();
                for c in chars.by_ref() {
                    if c == '"' {
                        break;
                    }
                    s.push(c);
                }
                tokens.push(format!("\"{s}"));
            }
            _ => {
                let mut s = String::new();
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() || "{}[]=,\"#".contains(c) {
                        break;
                    }
                    s.push(c);
                    chars.next();
                }
                tokens.push(s);
            }
        }
    }
    let mut pos = 0;
    block(&tokens, &mut pos)
}

fn block(t: &[String], pos: &mut usize) -> Vec<(String, Node)> {
    let mut out = Vec::new();
    while *pos < t.len() {
        let key = t[*pos].clone();
        *pos += 1;
        if key == "}" {
            break;
        }
        match t.get(*pos).map(|s| s.as_str()) {
            Some("{") => {
                *pos += 1;
                out.push((key, Node::Block(block(t, pos))));
            }
            Some("=") => {
                *pos += 1;
                if t.get(*pos).map(|s| s.as_str()) == Some("[") {
                    *pos += 1;
                    let mut list = Vec::new();
                    while *pos < t.len() && t[*pos] != "]" {
                        list.push(t[*pos].trim_start_matches('"').to_string());
                        *pos += 1;
                    }
                    *pos += 1;
                    out.push((key, Node::List(list)));
                } else if let Some(v) = t.get(*pos) {
                    out.push((key, Node::Value(v.trim_start_matches('"').to_string())));
                    *pos += 1;
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lvm_text_metadata_parses() {
        let text = "vg0 {\nid = \"x\"\nextent_size = 8192\nphysical_volumes {\npv0 {\npe_start = 2048\n}\n}\nlogical_volumes {\nroot {\nsegment1 {\nstart_extent = 0\nextent_count = 4\ntype = \"striped\"\nstripe_count = 1 # linear\nstripes = [\n\"pv0\", 10\n]\n}\n}\n}\n}\n";
        let tree = lvm_parse(text);
        assert_eq!(tree.len(), 1);
        let Node::Block(vg) = &tree[0].1 else { panic!() };
        assert!(vg.iter().any(|(k, _)| k == "logical_volumes"));
    }
}
