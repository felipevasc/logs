//! Evidence containers: turns an image file into the byte stream of the media it holds.

pub mod ewf;
pub mod qcow;
pub mod vhd;
pub mod vmdk;

use super::io::{read_some, Concat, FileSource, Shared, Source};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Serialize, Clone, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ContainerInfo {
    pub format: String,
    pub segments: Vec<String>,
    pub media_size: u64,
    pub sector_size: u32,
    pub metadata: Vec<(String, String)>,
    pub stored_hashes: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub compressed: bool,
    /// Formats recognised but not readable (L01, Ex01, AD1, …).
    pub unsupported: Option<String>,
}

pub struct Opened {
    pub source: Shared,
    pub info: ContainerInfo,
}

pub fn open(path: &Path) -> Result<Opened, String> {
    let mut info = ContainerInfo::default();
    let source = open_path(path, &mut info, 0)?;
    if info.segments.is_empty() {
        info.segments.push(path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
    }
    if info.media_size == 0 {
        info.media_size = source.len();
    }
    if info.sector_size == 0 {
        info.sector_size = 512;
    }
    Ok(Opened { source, info })
}

pub(crate) fn open_path(path: &Path, info: &mut ContainerInfo, depth: usize) -> Result<Shared, String> {
    let file = FileSource::open(path).map_err(|e| format!("Não foi possível abrir {}: {e}", path.display()))?;
    let head = read_some(&file, 0, 4096).map_err(|e| e.to_string())?;
    if head.starts_with(ewf::SIGNATURE) {
        return ewf::open(path, info);
    }
    if head.starts_with(ewf::LOGICAL) {
        return unsupported(info, "L01 (EnCase lógico)", "Imagens lógicas L01 ainda não são lidas. Exporte os arquivos ou use uma imagem física E01.");
    }
    if head.starts_with(ewf::EWF2) || head.starts_with(b"LEF2") {
        return unsupported(info, "Ex01/Lx01 (EWF2)", "O formato EWF2 ainda não é lido. Converta para E01 (ewfexport) ou raw.");
    }
    if head.starts_with(b"ADSEGMENTEDFILE") {
        return unsupported(info, "AD1 (FTK lógico)", "Imagens AD1 são lógicas e proprietárias: abra-as no FTK Imager e exporte os arquivos ou crie uma imagem E01/raw.");
    }
    if head.starts_with(b"vhdxfile") {
        return vhd::open_vhdx(path, info, depth);
    }
    if head.starts_with(qcow::MAGIC) {
        return qcow::open(path, info, depth);
    }
    if vmdk::is_sparse(&head) || (file.len() < 1 << 20 && vmdk::is_descriptor(&head)) {
        return vmdk::open(path, info, depth);
    }
    if head.starts_with(b"COWD") {
        return unsupported(info, "VMDK ESX esparso (COWD)", "Este tipo de snapshot do ESX ainda não é lido; consolide o disco ou converta para VMDK flat.");
    }
    if vhd::is_vhd(&file) {
        return vhd::open_vhd(path, info, depth);
    }
    if head.starts_with(b"AFF") || head.starts_with(b"PK\x03\x04") && path.extension().map(|e| e.eq_ignore_ascii_case("aff4")).unwrap_or(false) {
        return unsupported(info, "AFF/AFF4", "Imagens AFF ainda não são lidas. Converta para E01 ou raw.");
    }
    // Raw: the media itself, possibly split in `.001`, `.002`…
    let parts = split_segments(path);
    info.format = if parts.len() > 1 { "Imagem bruta (segmentada)".into() } else { "Imagem bruta".into() };
    if parts.len() > 1 {
        info.segments = parts.iter().map(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()).collect();
        let mut sources: Vec<Shared> = Vec::new();
        for p in &parts {
            sources.push(Arc::new(FileSource::open(p).map_err(|e| format!("Segmento {} indisponível: {e}", p.display()))?));
        }
        return Ok(Arc::new(Concat::new(sources)));
    }
    Ok(Arc::new(file))
}

fn unsupported(info: &mut ContainerInfo, format: &str, message: &str) -> Result<Shared, String> {
    info.format = format.into();
    info.unsupported = Some(message.into());
    Ok(Arc::new(super::io::Bytes(Vec::new())))
}

/// `name.001` → every consecutive `name.NNN` that exists (also `.aa`/`.ab` from `split`).
pub fn split_segments(path: &Path) -> Vec<PathBuf> {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else { return vec![path.to_path_buf()] };
    if ext.len() >= 3 && ext.chars().all(|c| c.is_ascii_digit()) && ext.trim_start_matches('0') == "1" {
        let width = ext.len();
        let mut out = vec![path.to_path_buf()];
        for n in 2.. {
            let p = path.with_extension(format!("{n:0width$}"));
            if !p.is_file() {
                break;
            }
            out.push(p);
        }
        return out;
    }
    if ext == "aa" {
        let mut out = vec![path.to_path_buf()];
        for n in 1..676u32 {
            let next = format!("{}{}", (b'a' + (n / 26) as u8) as char, (b'a' + (n % 26) as u8) as char);
            let p = path.with_extension(next);
            if !p.is_file() {
                break;
            }
            out.push(p);
        }
        return out;
    }
    vec![path.to_path_buf()]
}
