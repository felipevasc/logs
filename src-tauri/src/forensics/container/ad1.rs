//! AD1: the logical image of FTK Imager ("Custom Content Image"). It holds chosen
//! files and folders, not sectors: a tree of items with metadata (dates,
//! attributes, MD5/SHA-1 taken at acquisition) and each file's content in
//! zlib-compressed blocks. The format is undocumented; this follows what the
//! community mapped (AD1-tools, pyad1) and was checked against FTK Imager 8 images.
//!
//! Segments `name.ad1`, `name.ad2`… each start with a 512-byte header
//! (`ADSEGMENTEDFILE`); their data, taken in order, is one logical stream that
//! starts with the `ADLOGICALIMAGE` header. Addresses inside the image are
//! offsets in that stream. The tree itself is read by [`crate::forensics::fs::ad1`].

use super::ContainerInfo;
use crate::forensics::io::{eof, is_file, open_file, read_some, Shared, Source};
use crate::forensics::util::{u32le, u64le};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const SEGMENTED: &[u8] = b"ADSEGMENTEDFILE";
pub const ENCRYPTED: &[u8] = b"ADCRYPT";
pub const LOGICAL: &[u8] = b"ADLOGICALIMAGE";
const SEGMENT_HEADER: u64 = 512;

/// `name.ad1` → `name.adN`.
pub fn segment_path(first: &Path, n: u32) -> PathBuf {
    first.with_extension(format!("ad{n}"))
}

/// The data of every segment as one stream. Segment `i` holds bytes
/// `[i·span, (i+1)·span)` of the logical image after its own header.
struct Segments {
    parts: Vec<Shared>,
    span: u64,
    len: u64,
}

impl Source for Segments {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((self.len - offset) as usize);
        let mut done = 0;
        while done < want {
            let at = offset + done as u64;
            let (index, inner) = ((at / self.span) as usize, at % self.span);
            let part = self.parts.get(index).ok_or_else(eof)?;
            let room = ((self.span - inner) as usize).min(want - done);
            let n = part.read_at(SEGMENT_HEADER + inner, &mut buf[done..done + room])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

/// FTK writes a text report next to the image (`name.ad1.txt`): case data and the
/// hashes it computed. Kept as metadata (FTK's image hash uses its own scheme, so
/// it cannot be compared with a hash of the files here).
fn report(first: &Path, info: &mut ContainerInfo) {
    let name = first.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let candidates = [first.with_file_name(format!("{name}.txt")), first.with_extension("txt")];
    let Some(path) = candidates.into_iter().find(|p| is_file(p)) else { return };
    let Ok(file) = open_file(&path) else { return };
    let raw = read_some(file.as_ref(), 0, 256 << 10).unwrap_or_default();
    let text = if raw.starts_with(&[0xff, 0xfe]) {
        crate::forensics::util::utf16(&raw[2..])
    } else {
        String::from_utf8_lossy(raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&raw)).into_owned()
    };
    let labels = [
        ("Created By", "Criado por"),
        ("Case Number", "Número do caso"),
        ("Evidence Number", "Número da evidência"),
        ("Unique Description", "Descrição"),
        ("Examiner", "Examinador"),
        ("Notes", "Observações"),
        ("Computer Name", "Computador da aquisição"),
        ("Acquisition started", "Aquisição iniciada"),
        ("Acquisition finished", "Aquisição concluída"),
        ("Source data size", "Tamanho dos dados de origem"),
    ];
    let mut section = "";
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            section = t;
            continue;
        }
        if let Some(rest) = t.strip_prefix("Created By") {
            info.metadata.push(("Criado por".into(), rest.trim().trim_start_matches(':').trim().to_string()));
            continue;
        }
        let Some((k, v)) = t.split_once(':') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if v.is_empty() || v == "N/A" {
            continue;
        }
        if let Some((_, label)) = labels.iter().find(|(key, _)| key.eq_ignore_ascii_case(k)) {
            if !info.metadata.iter().any(|(l, _)| l == label) {
                info.metadata.push((label.to_string(), v.to_string()));
            }
        } else if section.eq_ignore_ascii_case("[Computed Hashes]") && (k == "MD5 Hash" || k == "SHA1 Hash") {
            let algo = if k == "MD5 Hash" { "MD5" } else { "SHA-1" };
            info.metadata.push((format!("{algo} da imagem no relatório do FTK"), v.to_string()));
        }
    }
    info.metadata.push(("Relatório do FTK".into(), path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
}

pub fn open(first: &Path, info: &mut ContainerInfo) -> Result<Shared, String> {
    let file = open_file(first).map_err(|e| format!("{}: {e}", first.display()))?;
    let head = read_some(file.as_ref(), 0, 1024).map_err(|e| e.to_string())?;
    if head.starts_with(ENCRYPTED) {
        info.format = "AD1 criptografado (FTK)".into();
        info.unsupported = Some("Esta imagem AD1 está criptografada (senha ou certificado do FTK). Abra-a no FTK Imager, informe a senha e exporte uma cópia sem criptografia.".into());
        return Ok(Arc::new(crate::forensics::io::Bytes(Vec::new())));
    }
    if !head.starts_with(SEGMENTED) || head.len() < 0x2C {
        return Err("Cabeçalho AD1 ausente ou truncado.".into());
    }
    let index = u32le(&head, 0x18);
    let count = u32le(&head, 0x1C).max(1);
    let fragments = u32le(&head, 0x22) as u64;
    let header_size = u32le(&head, 0x28) as u64;
    if header_size != SEGMENT_HEADER {
        info.warnings.push(format!("Cabeçalho de segmento com {header_size} bytes (esperado 512)."));
    }
    if index > 1 {
        return Err(format!("Este é o segmento {index} da imagem AD1: abra o primeiro (.ad1)."));
    }
    let mut parts: Vec<Shared> = vec![file];
    for n in 2..=count.min(10_000) {
        let path = segment_path(first, n);
        if !is_file(&path) {
            info.warnings.push(format!("Faltam segmentos a partir de {}: o que estiver neles não pode ser lido.", path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()));
            break;
        }
        let part = open_file(&path).map_err(|e| format!("Segmento {}: {e}", path.display()))?;
        if read_some(part.as_ref(), 0, 16).map(|h| !h.starts_with(SEGMENTED)).unwrap_or(true) {
            return Err(format!("{} não é um segmento AD1.", path.display()));
        }
        parts.push(part);
    }
    info.segments = (1..=parts.len() as u32).map(|n| segment_path(first, n).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()).collect();
    // Every segment but the last holds `fragments` blocks of 64 KiB.
    let data = |p: &Shared| p.len().saturating_sub(SEGMENT_HEADER);
    let span = if fragments > 0 { fragments * 65536 } else { data(&parts[0]).max(1) };
    if parts.len() > 1 && parts[..parts.len() - 1].iter().any(|p| data(p) < span) {
        info.warnings.push("Um segmento intermediário é menor que o declarado: parte da imagem pode faltar.".into());
    }
    let len = (parts.len() as u64 - 1) * span + data(parts.last().unwrap_or(&parts[0])).min(span);
    let stream: Shared = Arc::new(Segments { parts, span, len });
    let logical = read_some(stream.as_ref(), 0, 0x200).map_err(|e| e.to_string())?;
    if !logical.starts_with(LOGICAL) {
        return Err("Imagem AD1 sem o cabeçalho lógico (ADLOGICALIMAGE).".into());
    }
    let version = u32le(&logical, 0x10);
    let chunk = u32le(&logical, 0x18);
    let name_len = (u32le(&logical, 0x2C) as usize).min(4096);
    let name_at = u64le(&logical, 0x34);
    let source_name = read_some(stream.as_ref(), name_at, name_len).map(|b| super::super::fs::ad1::text(&b)).unwrap_or_default();
    info.format = "AD1 · imagem lógica do FTK".into();
    info.media_size = len;
    info.sector_size = 512;
    info.compressed = true;
    info.metadata.push(("Tipo".into(), "Imagem lógica: arquivos e pastas escolhidos na coleta, sem setores nem espaço livre".into()));
    if !source_name.is_empty() {
        info.metadata.push(("Origem dos dados".into(), source_name));
    }
    info.metadata.push(("Versão do formato".into(), version.to_string()));
    info.metadata.push(("Bloco compactado".into(), format!("{} KiB (zlib)", chunk / 1024)));
    if !(3..=4).contains(&version) {
        info.warnings.push(format!("Versão {version} do AD1 não foi testada; a leitura pode falhar em parte."));
    }
    report(first, info);
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use crate::forensics::fs::{ad1::tests::build, FileSystem};
    use crate::forensics::io::read_some;

    #[test]
    fn segments_join_into_one_stream() {
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        let data: Vec<u8> = (0..150_000).map(|_| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; (x >> 24) as u8 }).collect();
        let segs = build(&[("d/a.bin", Some(&data))], 1, 65536);
        assert!(segs.len() >= 3, "{}", segs.len());
        let dir = std::env::temp_dir().join(format!("loginsight-ad1s-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, s) in segs.iter().enumerate() {
            std::fs::write(dir.join(format!("x.ad{}", i + 1)), s).unwrap();
        }
        let opened = super::super::open(&dir.join("x.ad1")).unwrap();
        assert_eq!(opened.info.segments.len(), segs.len());
        let fs = crate::forensics::fs::ad1::Ad1::open(opened.source.clone()).unwrap();
        let d = fs.list(fs.root()).unwrap()[0].id;
        let a = fs.list(d).unwrap()[0].id;
        let src = fs.open(a, "").unwrap();
        assert_eq!(read_some(src.as_ref(), 0, data.len()).unwrap(), data);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
