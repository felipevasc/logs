//! Tauri commands of Estrutura → Imagens e memória. Images and dumps are only
//! chosen in native pickers opened here; the page holds a token per open image.

use super::container::{self, ContainerInfo};
use super::fs::{self as filesystem, Entry, FileSystem, FsInfo};
use super::io::{read_some, FileSource, Shared, Slice, Source};
use super::memory::{self, scan::Indicator, windows::Report, Memory, MemoryInfo};
use super::output::{self, Origin, Out};
use super::registry::Hive;
use super::triage::{self, TriageOptions, TriageResult, Vol};
use super::volume::{self, Mapped, Volume};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

enum Content {
    Disk { source: Shared, info: ContainerInfo, volumes: Vec<Mapped> },
    Memory(Memory),
}

struct Session {
    name: String,
    path: PathBuf,
    size: u64,
    content: Content,
    output: Mutex<Option<PathBuf>>,
    filesystems: Mutex<HashMap<usize, Arc<dyn FileSystem>>>,
    hive: Mutex<Option<((usize, u64), Arc<Hive>)>>,
    report: Mutex<Option<Arc<Report>>>,
    indicators: Mutex<Option<Arc<(Vec<Indicator>, bool)>>>,
}

static SESSIONS: LazyLock<Mutex<HashMap<String, Arc<Session>>>> = LazyLock::new(Default::default);

fn session(token: &str) -> Result<Arc<Session>, String> {
    SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).get(token).cloned().ok_or_else(|| "Abra a imagem novamente.".to_string())
}

fn reporting<T>(app: tauri::AppHandle, f: impl FnOnce() -> T) -> T {
    crate::operations::with_reporter(Arc::new(move |progress: crate::operations::Progress| {
        let _ = app.emit("operation-progress", progress);
    }), f)
}

fn id_of(s: &str) -> Result<u64, String> {
    s.parse::<u64>().map_err(|_| "Item inválido.".to_string())
}

/// Entries carry 64-bit ids (beyond what JavaScript numbers hold): sent as text.
fn entry_json(e: &Entry, path: Option<&str>) -> Value {
    let mut v = serde_json::to_value(e).unwrap_or(Value::Null);
    if let Some(m) = v.as_object_mut() {
        m.insert("id".into(), json!(e.id.to_string()));
        m.insert("parent".into(), json!(e.parent.to_string()));
        if let Some(p) = path {
            m.insert("path".into(), json!(p));
        }
    }
    v
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    token: String,
    name: String,
    path: String,
    size: u64,
    kind: &'static str,
    container: Option<ContainerInfo>,
    volumes: Vec<Volume>,
    gaps: Vec<(u64, u64)>,
    memory: Option<MemoryInfo>,
    output: Option<String>,
}

fn overview(token: &str, s: &Session) -> Overview {
    let output = s.output.lock().unwrap().as_ref().map(|b| output::root_for(b, &s.name).display().to_string());
    match &s.content {
        Content::Disk { source, info, volumes } => Overview {
            token: token.into(),
            name: s.name.clone(),
            path: s.path.display().to_string(),
            size: s.size,
            kind: "disk",
            container: Some(info.clone()),
            volumes: volumes.iter().map(|m| m.volume.clone()).collect(),
            gaps: gaps(source.len(), volumes),
            memory: None,
            output,
        },
        Content::Memory(m) => Overview {
            token: token.into(),
            name: s.name.clone(),
            path: s.path.display().to_string(),
            size: s.size,
            kind: "memory",
            container: None,
            volumes: Vec::new(),
            gaps: Vec::new(),
            memory: Some(match m {
                Memory::Physical(_, i) | Memory::Minidump(_, i) => i.clone(),
            }),
            output,
        },
    }
}

/// Disk areas outside every partition (≥ 1 MiB), where old data may remain.
fn gaps(len: u64, volumes: &[Mapped]) -> Vec<(u64, u64)> {
    let mut used: Vec<(u64, u64)> = volumes.iter().filter(|m| m.volume.scheme != "LVM").map(|m| (m.volume.start, m.volume.start + m.volume.size)).collect();
    used.sort();
    let mut out = Vec::new();
    let mut at = 1 << 20;
    for (s, e) in used {
        if s > at && s - at >= 1 << 20 {
            out.push((at, s - at));
        }
        at = at.max(e);
    }
    if len > at && len - at >= 1 << 20 {
        out.push((at, len - at));
    }
    out
}

fn pick(app: &tauri::AppHandle, kind: &str) -> Option<PathBuf> {
    let mut picker = app.dialog().file();
    picker = match kind {
        "memory" => picker.set_title("Abrir cópia da memória").add_filter("Memória", &["mem", "vmem", "raw", "dmp", "lime", "core", "bin", "dump", "elf"]),
        _ => picker.set_title("Abrir imagem de disco").add_filter("Imagens de disco", &["e01", "ex01", "l01", "raw", "dd", "img", "001", "vhd", "vhdx", "vmdk", "qcow2", "qcow", "bin", "iso", "aff", "ad1"]),
    };
    picker = picker.add_filter("Todos os arquivos", &["*"]);
    if let Some(window) = app.get_webview_window("main") {
        picker = picker.set_parent(&window);
    }
    picker.blocking_pick_file().and_then(|p| p.into_path().ok())
}

fn open_path(path: &Path, kind: &str) -> Result<Session, String> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let file = FileSource::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let head = read_some(&file, 0, 0x2000).map_err(|e| e.to_string())?;
    drop(file);
    let memory_like = memory::looks_like_memory(path, &head);
    let strong_memory = head.starts_with(b"PAGEDU64") || head.starts_with(b"PAGEDUMP") || head.starts_with(b"MDMP") || u32::from_le_bytes([head[0], head[1], head[2], head[3]]) == 0x4C69_4D45 || (head.starts_with(b"\x7fELF") && head.get(16) == Some(&4));
    let new = |content: Content, size: u64| Session { name: name.clone(), path: path.to_path_buf(), size, content, output: Mutex::new(None), filesystems: Mutex::new(HashMap::new()), hive: Mutex::new(None), report: Mutex::new(None), indicators: Mutex::new(None) };
    if kind == "memory" || strong_memory {
        let m = memory::open(path)?;
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        return Ok(new(Content::Memory(m), size));
    }
    let opened = container::open(path)?;
    if let Some(u) = &opened.info.unsupported {
        return Err(u.clone());
    }
    let volumes = volume::scan(&opened.source);
    if volumes.is_empty() && kind == "auto" && memory_like {
        let m = memory::open(path)?;
        let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        return Ok(new(Content::Memory(m), size));
    }
    let size = opened.info.media_size;
    Ok(new(Content::Disk { source: opened.source, info: opened.info, volumes }, size))
}

#[tauri::command]
pub async fn forensic_open(app: tauri::AppHandle, kind: String) -> Result<Option<Overview>, String> {
    crate::offload(move || {
        let Some(path) = pick(&app, &kind) else { return Ok(None) };
        if !path.is_file() {
            return Err("Escolha um arquivo.".into());
        }
        let s = open_path(&path, &kind)?;
        let token = uuid::Uuid::new_v4().simple().to_string();
        let ov = overview(&token, &s);
        SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).insert(token, Arc::new(s));
        Ok(Some(ov))
    })
    .await?
}

#[tauri::command]
pub async fn forensic_overview(token: String) -> Result<Overview, String> {
    let s = session(&token)?;
    Ok(overview(&token, &s))
}

#[tauri::command]
pub async fn forensic_close(token: String) -> Result<(), String> {
    SESSIONS.lock().unwrap_or_else(|e| e.into_inner()).remove(&token);
    Ok(())
}

fn filesystem(s: &Session, index: usize) -> Result<Arc<dyn FileSystem>, String> {
    if let Some(f) = s.filesystems.lock().unwrap().get(&index) {
        return Ok(f.clone());
    }
    let Content::Disk { volumes, .. } = &s.content else { return Err("Não é uma imagem de disco.".into()) };
    let m = volumes.iter().find(|m| m.volume.index == index).ok_or("Volume inexistente.")?;
    if !m.volume.readable {
        return Err(m.volume.note.clone().unwrap_or_else(|| format!("{} ainda não é navegado.", m.volume.filesystem)));
    }
    crate::operations::report_progress("imagem", "fs-open", "Lendo a estrutura do sistema de arquivos", 0, 1, "volumes", 0);
    let f = filesystem::open(&m.volume.filesystem, m.source.clone())?;
    s.filesystems.lock().unwrap().insert(index, f.clone());
    Ok(f)
}

fn volume_label(s: &Session, index: usize) -> String {
    if let Content::Disk { volumes, .. } = &s.content {
        if let Some(m) = volumes.iter().find(|m| m.volume.index == index) {
            let l = if !m.volume.label.is_empty() { m.volume.label.clone() } else { String::new() };
            return if l.is_empty() { format!("Volume {} ({})", index + 1, m.volume.filesystem) } else { format!("Volume {} - {l}", index + 1) };
        }
    }
    format!("Volume {}", index + 1)
}

#[tauri::command]
pub async fn forensic_filesystem(app: tauri::AppHandle, token: String, volume: usize, operation_id: Option<String>) -> Result<FsInfo, String> {
    crate::offload_operation(operation_id, move || reporting(app, || {
        let s = session(&token)?;
        Ok(filesystem(&s, volume)?.info())
    }))
    .await?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Listing {
    dir: String,
    path: String,
    parent: Option<String>,
    entries: Vec<Value>,
}

fn forensic_list_impl(s: &Session, volume: usize, dir: Option<String>) -> Result<Listing, String> {
    let f = filesystem(&s, volume)?;
    let dir = match dir {
        Some(d) => id_of(&d)?,
        None => f.root(),
    };
    let mut entries = f.list(dir)?;
    entries.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    let parent = (dir != f.root()).then(|| f.stat(dir).map(|e| e.parent.to_string()).unwrap_or_else(|_| f.root().to_string()));
    Ok(Listing { dir: dir.to_string(), path: f.path(dir), parent, entries: entries.iter().map(|e| entry_json(e, None)).collect() })
}

#[tauri::command]
pub async fn forensic_list(token: String, volume: usize, dir: Option<String>) -> Result<Listing, String> {
    crate::offload(move || { let s = session(&token)?; forensic_list_impl(&s, volume, dir) }).await?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindQuery {
    #[serde(default)]
    text: String,
    #[serde(default)]
    deleted_only: bool,
    /// "" | logs | artifacts | executables | documents | archives | flagged
    #[serde(default)]
    category: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    entries: Vec<Value>,
    total: u64,
    truncated: bool,
    by_recovery: Vec<(String, u64)>,
}

fn category_match(cat: &str, path: &str, e: &Entry) -> bool {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, x)| x).unwrap_or("");
    match cat {
        "" => true,
        "logs" => triage::classify(path).map(|k| matches!(k, "evtx" | "log" | "pf" | "wer" | "utmp" | "btmp")).unwrap_or(false),
        "artifacts" => triage::classify(path).is_some(),
        "executables" => matches!(ext, "exe" | "dll" | "sys" | "ps1" | "bat" | "cmd" | "vbs" | "js" | "hta" | "scr" | "msi" | "jar" | "sh" | "elf" | "so" | "py" | "psm1"),
        "documents" => matches!(ext, "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf" | "txt" | "rtf" | "odt" | "ods" | "csv" | "eml" | "msg" | "pst" | "ost"),
        "archives" => matches!(ext, "zip" | "7z" | "rar" | "gz" | "tar" | "tgz" | "bz2" | "xz" | "cab" | "iso"),
        "flagged" => !e.flags.is_empty(),
        _ => true,
    }
}

fn forensic_find_impl(s: &Session, volume: usize, query: FindQuery) -> Result<Found, String> {
    let f = filesystem(&s, volume)?;
    let limit = query.limit.unwrap_or(5000).min(50_000);
    let text = query.text.trim().to_lowercase();
    let pattern = (text.contains('*') || text.contains('?')).then(|| {
        let re = format!("^{}$", regex::escape(&text).replace("\\*", ".*").replace("\\?", "."));
        regex::Regex::new(&re).ok()
    }).flatten();
    let mut entries = Vec::new();
    let mut total = 0u64;
    let mut recov: HashMap<String, u64> = HashMap::new();
    let info_total = f.info().entries as usize;
    let mut seen = 0usize;
    f.walk(&mut |e, path| {
        seen += 1;
        if seen % 50_000 == 0 {
            crate::operations::report_progress("imagem", "fs-find", "Procurando", seen, info_total.max(seen), "itens", total as usize);
        }
        if query.deleted_only && !e.deleted {
            return true;
        }
        if !text.is_empty() {
            let name = e.name.to_lowercase();
            let ok = match &pattern {
                Some(re) => re.is_match(&name),
                None => name.contains(&text) || path.to_lowercase().contains(&text),
            };
            if !ok {
                return true;
            }
        }
        if !category_match(&query.category, path, e) {
            return true;
        }
        total += 1;
        if e.deleted {
            *recov.entry(e.recovery.unwrap_or("-").to_string()).or_default() += 1;
        }
        if entries.len() < limit {
            entries.push(entry_json(e, Some(path)));
        }
        true
    })?;
    let mut by_recovery: Vec<(String, u64)> = recov.into_iter().collect();
    by_recovery.sort_by(|a, b| b.1.cmp(&a.1));
    Ok(Found { truncated: total as usize > entries.len(), entries, total, by_recovery })
}

#[tauri::command]
pub async fn forensic_find(app: tauri::AppHandle, token: String, volume: usize, query: FindQuery, operation_id: Option<String>) -> Result<Found, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_find_impl(&s, volume, query) })).await?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detail {
    entry: Value,
    path: String,
    preview_kind: &'static str,
    preview: String,
    signature: String,
    artifact: Option<&'static str>,
}

fn signature_of(b: &[u8]) -> String {
    let sigs: [(&[u8], &str); 20] = [
        (b"MZ", "Executável do Windows (PE)"),
        (b"\x7fELF", "Executável Linux (ELF)"),
        (b"ElfFile\0", "Log de eventos do Windows (EVTX)"),
        (b"regf", "Colmeia do registro"),
        (b"SQLite format 3\0", "Banco SQLite"),
        (b"PK\x03\x04", "ZIP / documento Office"),
        (b"%PDF", "PDF"),
        (b"\xff\xd8\xff", "Imagem JPEG"),
        (b"\x89PNG", "Imagem PNG"),
        (b"MAM\x04", "Prefetch compactado"),
        (b"L\0\0\0\x01\x14\x02\0", "Atalho (LNK)"),
        (b"\x1f\x8b", "Compactado gzip"),
        (b"7z\xbc\xaf", "Compactado 7-Zip"),
        (b"Rar!", "Compactado RAR"),
        (b"\xd0\xcf\x11\xe0", "Documento OLE (Office antigo, MSG)"),
        (b"{\\rtf", "RTF"),
        (b"<?xml", "XML"),
        (b"\xff\xfe<\0", "XML (UTF-16)"),
        (b"#!", "Script"),
        (b"MDMP", "Minidump"),
    ];
    sigs.iter().find(|(s, _)| b.starts_with(s)).map(|(_, n)| n.to_string()).unwrap_or_default()
}

fn forensic_stat_impl(s: &Session, volume: usize, id: String, stream: Option<String>) -> Result<Detail, String> {
    let f = filesystem(&s, volume)?;
    let id = id_of(&id)?;
    let e = f.stat(id)?;
    let path = f.path(id);
    let (mut kind, mut preview, mut signature) = ("none", String::new(), String::new());
    if !e.dir && e.readable {
        if let Ok(src) = f.open(id, stream.as_deref().unwrap_or("")) {
            let head = read_some(src.as_ref(), 0, 16 << 10).unwrap_or_default();
            signature = signature_of(&head);
            let utf16 = head.len() >= 4 && head[1] == 0 && head[3] == 0 && head[0] != 0;
            let text = if utf16 || head.starts_with(&[0xff, 0xfe]) { super::util::utf16(head.strip_prefix(&[0xff, 0xfe]).unwrap_or(&head)) } else { String::from_utf8_lossy(&head).into_owned() };
            let printable = text.chars().filter(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')).count();
            if !head.is_empty() && printable * 100 >= text.chars().count().max(1) * 95 {
                kind = "text";
                preview = text;
            } else if !head.is_empty() {
                kind = "hex";
                preview = head.chunks(16).take(256).enumerate().map(|(i, c)| {
                    let hex: Vec<String> = c.iter().map(|b| format!("{b:02x}")).collect();
                    let asc: String = c.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
                    format!("{:08x}  {:<48} {asc}", i * 16, hex.join(" "))
                }).collect::<Vec<_>>().join("\n");
            }
        }
    }
    Ok(Detail { entry: entry_json(&e, Some(&path)), artifact: triage::classify(&path), path, preview_kind: kind, preview, signature })
}

#[tauri::command]
pub async fn forensic_stat(token: String, volume: usize, id: String, stream: Option<String>) -> Result<Detail, String> {
    crate::offload(move || { let s = session(&token)?; forensic_stat_impl(&s, volume, id, stream) }).await?
}

fn forensic_hash_impl(s: &Session, volume: usize, id: String) -> Result<Vec<(String, String)>, String> {
    let f = filesystem(&s, volume)?;
    let src = f.open(id_of(&id)?, "")?;
    hashes(src.as_ref(), "Calculando hashes do arquivo")
}

#[tauri::command]
pub async fn forensic_hash(app: tauri::AppHandle, token: String, volume: usize, id: String, operation_id: Option<String>) -> Result<Vec<(String, String)>, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_hash_impl(&s, volume, id) })).await?
}

fn hashes(src: &dyn Source, label: &'static str) -> Result<Vec<(String, String)>, String> {
    use sha2::Digest;
    let len = src.len();
    let mut sha = sha2::Sha256::new();
    let mut md5 = super::hash::Md5::default();
    let mut sha1 = super::hash::Sha1::default();
    let mut off = 0u64;
    while off < len {
        crate::operations::check()?;
        let chunk = read_some(src, off, ((len - off) as usize).min(8 << 20)).map_err(|e| e.to_string())?;
        if chunk.is_empty() {
            break;
        }
        sha.update(&chunk);
        md5.update(&chunk);
        sha1.update(&chunk);
        off += chunk.len() as u64;
        crate::operations::report_progress("imagem", "hash", label, (off >> 20) as usize, (len >> 20).max(1) as usize, "MB", 0);
    }
    Ok(vec![("MD5".into(), md5.hex()), ("SHA-1".into(), sha1.hex()), ("SHA-256".into(), output::hex(&sha.finalize()))])
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    computed: Vec<(String, String)>,
    stored: Vec<(String, String)>,
    matches: Option<bool>,
}

fn forensic_verify_impl(s: &Session) -> Result<Verification, String> {
    let (computed, stored) = match &s.content {
        Content::Disk { source, info, .. } => (hashes(source.as_ref(), "Verificando a imagem inteira")?, info.stored_hashes.clone()),
        Content::Memory(_) => (hashes(&FileSource::open(&s.path).map_err(|e| e.to_string())?, "Verificando o arquivo de memória")?, Vec::new()),
    };
    let norm = |k: &str| k.to_ascii_uppercase().replace('-', "");
    let mut matches = None;
    for (k, v) in &stored {
        if let Some((_, c)) = computed.iter().find(|(ck, _)| norm(ck) == norm(k)) {
            let ok = c.eq_ignore_ascii_case(v.trim());
            matches = Some(matches.unwrap_or(true) && ok);
        }
    }
    if let Some(base) = s.output.lock().unwrap().clone() {
        if let Ok(mut out) = Out::open(&base, &s.name, describe(&s)) {
            let _ = out.custody_line(json!({"@timestamp": output::now_iso(), "message": format!("Integridade da mídia verificada: {}", match matches { Some(true) => "confere com o hash gravado na aquisição", Some(false) => "NÃO confere com o hash gravado", None => "sem hash gravado para comparar" }), "event.category": "custody", "event.action": "verified", "hashes": computed.clone(), "stored": stored.clone()}));
        }
    }
    Ok(Verification { computed, stored, matches })
}

#[tauri::command]
pub async fn forensic_verify(app: tauri::AppHandle, token: String, operation_id: Option<String>) -> Result<Verification, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_verify_impl(&s) })).await?
}

fn describe(s: &Session) -> Value {
    match &s.content {
        Content::Disk { info, volumes, .. } => json!({
            "source.path": s.path.display().to_string(), "source.size": s.size, "source.format": info.format,
            "source.segments": info.segments, "source.case": info.metadata, "source.stored_hashes": info.stored_hashes,
            "source.volumes": volumes.iter().map(|m| format!("{} {} {} ({} bytes)", m.volume.index + 1, m.volume.filesystem, m.volume.label, m.volume.size)).collect::<Vec<_>>(),
        }),
        Content::Memory(m) => {
            let i = match m {
                Memory::Physical(_, i) | Memory::Minidump(_, i) => i,
            };
            json!({"source.path": s.path.display().to_string(), "source.size": s.size, "source.format": i.format, "source.details": i.details})
        }
    }
}

#[tauri::command]
pub async fn forensic_choose_output(app: tauri::AppHandle, token: String) -> Result<Option<String>, String> {
    crate::offload(move || {
        let s = session(&token)?;
        let mut picker = app.dialog().file().set_title("Pasta onde guardar o que for extraído");
        if let Some(window) = app.get_webview_window("main") {
            picker = picker.set_parent(&window);
        }
        let Some(dir) = picker.blocking_pick_folder().and_then(|p| p.into_path().ok()) else { return Ok(None) };
        // Never write inside the evidence's own folder tree by accident? Allowed, but never over it.
        let root = output::root_for(&dir, &s.name);
        if root.starts_with(&s.path) {
            return Err("Escolha uma pasta fora da imagem.".into());
        }
        Out::open(&dir, &s.name, describe(&s))?;
        *s.output.lock().unwrap() = Some(dir);
        Ok(Some(root.display().to_string()))
    })
    .await?
}

fn out_for(s: &Session) -> Result<Out, String> {
    let base = s.output.lock().unwrap().clone().ok_or("Escolha antes a pasta de trabalho.")?;
    Out::open(&base, &s.name, describe(s))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemRef {
    volume: usize,
    id: String,
    #[serde(default)]
    stream: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Extracted {
    root: String,
    files: u64,
    bytes: u64,
    written: Vec<String>,
    analysis: Vec<String>,
}

fn forensic_extract_impl(s: &Session, items: Vec<ItemRef>) -> Result<Extracted, String> {
    let mut out = out_for(&s)?;
    let mut written = Vec::new();
    let mut by_vol: HashMap<usize, Vec<(u64, String)>> = HashMap::new();
    for i in &items {
        by_vol.entry(i.volume).or_default().push((id_of(&i.id)?, i.stream.clone().unwrap_or_default()));
    }
    for (v, ids) in by_vol {
        let vol = Vol { index: v, label: volume_label(&s, v), fs: filesystem(&s, v)? };
        written.extend(triage::extract(&vol, &ids, &mut out)?);
    }
    Ok(Extracted { root: out.root.display().to_string(), files: out.files, bytes: out.bytes, written, analysis: out.analysis.iter().map(|p| p.display().to_string()).collect() })
}

#[tauri::command]
pub async fn forensic_extract(app: tauri::AppHandle, token: String, items: Vec<ItemRef>, operation_id: Option<String>) -> Result<Extracted, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_extract_impl(&s, items) })).await?
}

fn forensic_triage_impl(s: &Session, options: &TriageOptions) -> Result<TriageResult, String> {
    let Content::Disk { volumes, .. } = &s.content else { return Err("A triagem é para imagens de disco.".into()) };
    let mut vols = Vec::new();
    let mut notes = Vec::new();
    for m in volumes.iter().filter(|m| m.volume.readable) {
        if !options.volumes.is_empty() && !options.volumes.contains(&m.volume.index) {
            continue;
        }
        match filesystem(s, m.volume.index) {
            Ok(fs) => vols.push(Vol { index: m.volume.index, label: volume_label(s, m.volume.index), fs }),
            Err(e) => notes.push(format!("{}: {e}", volume_label(s, m.volume.index))),
        }
    }
    if vols.is_empty() {
        return Err(notes.first().cloned().unwrap_or_else(|| "Nenhum volume legível nesta imagem.".into()));
    }
    let mut out = out_for(s)?;
    let mut r = triage::run(&vols, &s.name, &mut out, options)?;
    r.notes.extend(notes);
    let _ = write_readme(&out.root, s, &r);
    Ok(r)
}

#[tauri::command]
pub async fn forensic_triage(app: tauri::AppHandle, token: String, options: TriageOptions, operation_id: Option<String>) -> Result<TriageResult, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_triage_impl(&s, &options) })).await?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectOptions {
    /// Also look for event log blocks and text logs in the free space of every volume
    /// and outside the partitions.
    #[serde(default)]
    carve: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Collected {
    triage: TriageResult,
    /// Bytes read by the signature search.
    scanned: u64,
    /// Files rebuilt from free space.
    carved: u64,
    /// Everything ready for the Análise (triage and recovery).
    analysis: Vec<String>,
}

/// One action for "every log there is": full triage, then (optionally) the logs
/// that only survive in free space.
fn forensic_collect_impl(s: &Session, options: &CollectOptions) -> Result<Collected, String> {
    let triage = forensic_triage_impl(s, &TriageOptions::default())?;
    let mut analysis = triage.analysis.clone();
    let (mut scanned, mut carved) = (0u64, 0u64);
    if options.carve {
        let Content::Disk { source, volumes, .. } = &s.content else { return Err("A coleta é para imagens de disco.".into()) };
        for m in volumes.iter().filter(|m| m.volume.readable) {
            crate::operations::check()?;
            let Ok(fs) = filesystem(s, m.volume.index) else { continue };
            let ranges = fs.free_ranges()?;
            if ranges.is_empty() {
                continue;
            }
            let label = volume_label(s, m.volume.index);
            let mut out = out_for(s)?;
            let r = carve_into(m.source.as_ref(), &ranges, super::carve::Kinds::logs_only(), "recuperados", "Procurando logs no espaço livre", &mut out, &format!("{label} (espaço livre)"))?;
            scanned += r.scanned;
            carved += r.saved;
            analysis.extend(r.analysis);
        }
        let ranges = gaps(source.len(), volumes);
        if !ranges.is_empty() {
            let mut out = out_for(s)?;
            let r = carve_into(source.as_ref(), &ranges, super::carve::Kinds::logs_only(), "recuperados", "Procurando logs fora das partições", &mut out, "disco (fora das partições)")?;
            scanned += r.scanned;
            carved += r.saved;
            analysis.extend(r.analysis);
        }
    }
    let mut seen = std::collections::HashSet::new();
    analysis.retain(|p| seen.insert(p.clone()));
    Ok(Collected { triage, scanned, carved, analysis })
}

#[tauri::command]
pub async fn forensic_collect(app: tauri::AppHandle, token: String, options: CollectOptions, operation_id: Option<String>) -> Result<Collected, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_collect_impl(&s, &options) })).await?
}

fn write_readme(root: &Path, s: &Session, r: &TriageResult) -> std::io::Result<()> {
    let mut t = format!("LogInsight · Imagens e memória\n\nOrigem: {}\nGerado em: {}\n\n", s.path.display(), output::now_iso());
    t += "Pastas\n  arquivos/     arquivos extraídos, na árvore original de cada volume\n  apagados/     arquivos apagados recuperados pelos metadados do sistema de arquivos\n  recuperados/  conteúdo recuperado por assinatura no espaço livre (sem nome original)\n  memoria/      material extraído da memória\n  _loginsight/  eventos gerados (JSON lines) e cadeia de custódia\n\n";
    t += &format!("Arquivos: {}  ·  Eventos de artefatos: {}  ·  Suspeitos: {}\n", r.files, r.events, r.suspicious);
    for (c, n) in &r.categories {
        t += &format!("  {c}: {n}\n");
    }
    let i = &r.insights;
    if let Some(w) = &i.window {
        t += &format!("\nJanela provável do incidente: {} → {} ({} acontecimentos)\n", w.start, w.end, w.count);
    }
    if !i.signals.is_empty() {
        t += "\nSinais de limpeza e ocultação\n";
        for g in &i.signals {
            t += &format!("  [{}] {}\n", g.severity, g.title);
        }
    }
    let high: Vec<_> = i.stories.iter().filter(|s| s.attention == "alta").collect();
    if !high.is_empty() {
        t += "\nHistórias de atenção alta\n";
        for s in high {
            t += &format!("  {}: {}\n", s.subject, s.summary);
        }
    }
    if i.window.is_some() || !i.signals.is_empty() || !i.stories.is_empty() {
        t += "  (detalhes em _loginsight/conclusoes.json e conclusoes.jsonl)\n";
    }
    if !r.notes.is_empty() {
        t += "\nObservações\n";
        for n in &r.notes {
            t += &format!("  - {n}\n");
        }
    }
    std::fs::write(root.join("LEIA-ME.txt"), t)
}

// ------------------------------------------------------------------ carving

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarveOptions {
    /// Volume index, or None for the areas outside partitions (disk) / the whole dump (memory).
    volume: Option<usize>,
    /// free | whole
    #[serde(default)]
    scope: String,
    /// logs | all
    #[serde(default)]
    kinds: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Carved {
    root: String,
    scanned: u64,
    found: Vec<Value>,
    saved: u64,
    analysis: Vec<String>,
    duplicates: u64,
}

fn ext_for(kind: &str) -> &'static str {
    match kind {
        "evtx" => "evtx",
        "log-text" => "log",
        "mft" => "mft",
        "registry" => "hive",
        "sqlite" => "sqlite",
        "prefetch" => "pf",
        "lnk" => "lnk",
        "pe" => "exe",
        "pdf" => "pdf",
        "zip" => "zip",
        "jpeg" => "jpg",
        "png" => "png",
        _ => "bin",
    }
}

pub(crate) fn carve_into(src: &dyn Source, ranges: &[(u64, u64)], kinds: super::carve::Kinds, area: &str, label: &'static str, out: &mut Out, origin_label: &str) -> Result<Carved, String> {
    use sha2::Digest;
    let mut found = Vec::new();
    let mut saved = 0u64;
    let mut duplicates = 0u64;
    let mut seen = std::collections::HashSet::new();
    // Consecutive EVTX chunks are kept together, as in the original file.
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut mft: Vec<Value> = Vec::new();
    let flush = |chunks: &mut Vec<(u64, Vec<u8>)>, out: &mut Out, saved: &mut u64| -> Result<(), String> {
        if chunks.is_empty() {
            return Ok(());
        }
        let first = chunks[0].0;
        let data = super::carve::evtx_file(&chunks.iter().map(|c| c.1.clone()).collect::<Vec<_>>());
        let dest = out.place(area, &["eventos", &format!("eventos-{first:012x}.evtx")]);
        let origin = Origin { path: format!("{origin_label} @ {first:#x}"), offset: Some(first), note: Some(format!("{} bloco(s) EVTX remontados", chunks.len())), ..Default::default() };
        let p = out.write(dest, &data, &origin)?;
        out.analysis.push(p);
        *saved += 1;
        chunks.clear();
        Ok(())
    };
    let scanned: u64 = ranges.iter().map(|r| r.1).sum();
    super::carve::scan(src, ranges, kinds, label, &mut |hit| {
        let digest = hit.bytes.as_ref().map(|b| sha2::Sha256::digest(b).to_vec());
        if let Some(d) = &digest {
            if !seen.insert(d.clone()) {
                duplicates += 1;
                return Ok(());
            }
        }
        let f = &hit.found;
        let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
        if hit.found.kind == "evtx" {
            if let Some(b) = hit.bytes {
                let adjacent = chunks.last().map(|(o, _)| *o + super::carve::EVTX_CHUNK as u64 == f.offset).unwrap_or(true);
                if !adjacent {
                    flush(&mut chunks, out, &mut saved)?;
                }
                chunks.push((f.offset, b));
                if chunks.len() >= 4096 {
                    flush(&mut chunks, out, &mut saved)?;
                }
            }
        } else if hit.found.kind == "mft" {
            if mft.len() < 500_000 {
                mft.push(json!({"@timestamp": f.first, "message": format!("Registro da MFT recuperado do espaço livre: {}", f.label), "event.category": "file", "event.action": "carved-mft-record", "event.dataset": "forense", "file.name": f.label, "file.detail": f.detail, "source.offset": f.offset}));
            }
        } else if let Some(b) = hit.bytes {
            let dest = out.place(area, &[f.kind, &format!("{}-{:012x}.{}", f.kind, f.offset, ext_for(f.kind))]);
            let origin = Origin { path: format!("{origin_label} @ {:#x}", f.offset), offset: Some(f.offset), note: Some(format!("{} {}", f.label, f.detail)), ..Default::default() };
            let p = out.write(dest, &b, &origin)?;
            if f.kind == "log-text" {
                out.analysis.push(p.clone());
            }
            if let Some(m) = v.as_object_mut() {
                m.insert("saved".into(), json!(p.strip_prefix(&out.root).unwrap_or(&p).display().to_string()));
            }
            saved += 1;
        }
        if found.len() < 20_000 {
            found.push(v);
        }
        Ok(())
    })?;
    flush(&mut chunks, out, &mut saved)?;
    if !mft.is_empty() {
        out.jsonl(&format!("mft-recuperada-{}.jsonl", uuid::Uuid::new_v4().simple().to_string().get(..6).unwrap_or("x")), mft)?;
    }
    out.finish()?;
    Ok(Carved { root: out.root.display().to_string(), scanned, found, saved, analysis: out.analysis.iter().map(|p| p.display().to_string()).collect(), duplicates })
}

impl Carved {
    #[cfg(test)]
    pub(crate) fn found_len(&self) -> usize {
        self.found.len()
    }
    #[cfg(test)]
    pub(crate) fn saved_count(&self) -> u64 {
        self.saved
    }
}

#[tauri::command]
pub async fn forensic_carve(app: tauri::AppHandle, token: String, options: CarveOptions, operation_id: Option<String>) -> Result<Carved, String> {
    crate::offload_operation(operation_id, move || reporting(app, || {
        let s = session(&token)?;
        let mut out = out_for(&s)?;
        let kinds = if options.kinds == "all" { super::carve::Kinds::all() } else { super::carve::Kinds::logs_only() };
        match &s.content {
            Content::Disk { source, volumes, .. } => match options.volume {
                Some(v) => {
                    let m = volumes.iter().find(|m| m.volume.index == v).ok_or("Volume inexistente.")?;
                    let ranges = if options.scope == "whole" || !m.volume.readable { vec![(0, m.volume.size)] } else { filesystem(&s, v)?.free_ranges()? };
                    let label = volume_label(&s, v);
                    carve_into(m.source.as_ref(), &ranges, kinds, "recuperados", "Procurando no espaço livre", &mut out, &format!("{label} (espaço livre)"))
                }
                None => {
                    let ranges = gaps(source.len(), volumes);
                    if ranges.is_empty() {
                        return Err("Não há áreas fora das partições nesta imagem.".into());
                    }
                    carve_into(source.as_ref(), &ranges, kinds, "recuperados", "Procurando fora das partições", &mut out, "disco (fora das partições)")
                }
            },
            Content::Memory(m) => {
                let file = FileSource::open(&s.path).map_err(|e| e.to_string())?;
                let ranges = match m {
                    Memory::Physical(p, _) => p.runs().iter().map(|r| (r.2, r.1)).collect(),
                    Memory::Minidump(md, _) => md.file_ranges(),
                };
                carve_into(&file, &ranges, kinds, "memoria", "Procurando logs na memória", &mut out, "memória")
            }
        }
    }))
    .await?
}

// ------------------------------------------------------------------ registry

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryView {
    hive: String,
    path: String,
    last_written: Option<String>,
    dirty: bool,
    hive_name: String,
    hive_written: Option<String>,
    subkeys: Vec<(String, Option<String>)>,
    values: Vec<(String, String, String)>,
    deleted: Vec<(String, Option<String>, String)>,
}

fn kind_name(k: u32) -> &'static str {
    match k {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BE",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => "?",
    }
}

fn forensic_registry_impl(s: &Session, volume: usize, id: String, key: String) -> Result<RegistryView, String> {
    let f = filesystem(&s, volume)?;
    let id = id_of(&id)?;
    let cached = s.hive.lock().unwrap().as_ref().filter(|(k, _)| *k == (volume, id)).map(|(_, h)| h.clone());
    let hive = match cached {
        Some(h) => h,
        None => {
            let src = f.open(id, "")?;
            if src.len() > 2 << 30 {
                return Err("Colmeia grande demais.".into());
            }
            let data = read_some(src.as_ref(), 0, src.len() as usize).map_err(|e| e.to_string())?;
            let h = Arc::new(Hive::parse(data)?);
            *s.hive.lock().unwrap() = Some(((volume, id), h.clone()));
            h
        }
    };
    let k = if key.is_empty() { Some(hive.root()) } else { hive.key(&key) };
    let k = k.ok_or("Chave não encontrada.")?;
    let mut subkeys: Vec<(String, Option<String>)> = k.subkeys().iter().map(|c| (c.name(), super::util::filetime_iso(c.last_written()))).collect();
    subkeys.sort_by(|a, b| a.0.to_lowercase().cmp(&b.0.to_lowercase()));
    let values = k.values().iter().map(|v| (if v.name.is_empty() { "(Padrão)".into() } else { v.name.clone() }, kind_name(v.kind).to_string(), v.text().chars().take(4000).collect())).collect();
    let deleted = if key.is_empty() { hive.deleted_keys().into_iter().take(2000).map(|(n, t, vals, parent)| (format!("{parent}\\{n}"), super::util::filetime_iso(t), vals.join(", "))).collect() } else { Vec::new() };
    Ok(RegistryView { hive: f.path(id), path: key, last_written: super::util::filetime_iso(k.last_written()), dirty: hive.dirty, hive_name: hive.name.clone(), hive_written: super::util::filetime_iso(hive.written), subkeys, values, deleted })
}

#[tauri::command]
pub async fn forensic_registry(token: String, volume: usize, id: String, key: String) -> Result<RegistryView, String> {
    crate::offload(move || { let s = session(&token)?; forensic_registry_impl(&s, volume, id, key) }).await?
}

// ------------------------------------------------------------------ memory

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryView {
    info: MemoryInfo,
    report: Option<Arc<Report>>,
    minidump: Option<Value>,
}

fn forensic_memory_impl(s: &Session) -> Result<MemoryView, String> {
    let Content::Memory(m) = &s.content else { return Err("Não é uma cópia da memória.".into()) };
    match m {
        Memory::Physical(p, info) => {
            let cached = s.report.lock().unwrap().clone();
            let report = match cached {
                Some(r) => r,
                None => {
                    let r = Arc::new(memory::windows::analyze(p, info)?);
                    *s.report.lock().unwrap() = Some(r.clone());
                    r
                }
            };
            Ok(MemoryView { info: info.clone(), report: Some(report), minidump: None })
        }
        Memory::Minidump(md, info) => Ok(MemoryView {
            info: info.clone(),
            report: None,
            minidump: Some(json!({"modules": md.modules, "handles": md.handles, "pid": md.pid, "created": md.created, "system": md.system})),
        }),
    }
}

#[tauri::command]
pub async fn forensic_memory(app: tauri::AppHandle, token: String, operation_id: Option<String>) -> Result<MemoryView, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_memory_impl(&s) })).await?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IndicatorsView {
    indicators: Vec<Indicator>,
    truncated: bool,
    total: usize,
}

fn memory_ranges(s: &Session) -> Result<(FileSource, Vec<(u64, u64)>), String> {
    let Content::Memory(m) = &s.content else { return Err("Não é uma cópia da memória.".into()) };
    let file = FileSource::open(&s.path).map_err(|e| e.to_string())?;
    let ranges = match m {
        Memory::Physical(p, _) => p.runs().iter().map(|r| (r.2, r.1)).collect(),
        Memory::Minidump(md, _) => md.file_ranges(),
    };
    Ok((file, ranges))
}

fn forensic_memory_scan_impl(s: &Session) -> Result<IndicatorsView, String> {
    let cached = s.indicators.lock().unwrap().clone();
    let r = match cached {
        Some(r) => r,
        None => {
            let (file, ranges) = memory_ranges(&s)?;
            let r = Arc::new(memory::scan::scan(&file, &ranges)?);
            *s.indicators.lock().unwrap() = Some(r.clone());
            r
        }
    };
    Ok(IndicatorsView { total: r.0.len(), indicators: r.0.iter().take(20_000).cloned().collect(), truncated: r.1 || r.0.len() > 20_000 })
}

#[tauri::command]
pub async fn forensic_memory_scan(app: tauri::AppHandle, token: String, operation_id: Option<String>) -> Result<IndicatorsView, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_memory_scan_impl(&s) })).await?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MemoryExport {
    root: String,
    events: u64,
    analysis: Vec<String>,
}

fn forensic_memory_export_impl(s: &Session) -> Result<MemoryExport, String> {
    let mut out = out_for(&s)?;
    let report = s.report.lock().unwrap().clone();
    let indicators = s.indicators.lock().unwrap().clone();
    let Content::Memory(m) = &s.content else { return Err("Não é uma cópia da memória.".into()) };
    let captured = report.as_ref().and_then(|r| r.system.iter().find(|(k, _)| k.starts_with("Memória capturada")).map(|(_, v)| v.clone())).or_else(|| match m {
        Memory::Physical(_, i) => i.details.iter().find(|(k, _)| k == "Gerado em").map(|(_, v)| v.clone()),
        Memory::Minidump(md, _) => md.created.clone(),
    });
    let mut events = 0u64;
    let image = s.name.clone();
    if let Some(r) = &report {
        let mut lines = Vec::new();
        for p in &r.processes {
            let suspicious = (!p.flags.is_empty()).then(|| p.flags.join("; "));
            let mut v = json!({
                "@timestamp": p.created.clone().or(captured.clone()),
                "message": format!("Processo {} (PID {}) {}{}", p.name, p.pid, if p.in_list { "em execução" } else if p.exited.is_some() { "encerrado" } else { "fora da lista" }, if p.command_line.is_empty() { String::new() } else { format!(": {}", p.command_line) }),
                "event.category": "process", "event.action": if p.in_list { "running" } else { "terminated" }, "event.dataset": "memoria",
                "process.pid": p.pid, "process.parent.pid": p.ppid, "process.name": p.name, "process.executable": p.image,
                "process.command_line": p.command_line, "process.working_directory": p.directory, "user.name": p.user,
                "process.end": p.exited, "process.modules": p.modules.len(), "observer.image": image,
            });
            let o = v.as_object_mut().unwrap();
            if let Some(sus) = suspicious {
                o.insert("artifact.suspicious".into(), json!(sus));
            }
            if let Some(d) = &p.decoded {
                o.insert("process.decoded_script".into(), json!(d));
            }
            lines.push(v);
            for reg in p.regions.iter().filter(|r| r.pe_header || r.writable) {
                lines.push(json!({"@timestamp": captured.clone(), "message": format!("Região executável fora dos módulos em {} (PID {}): {} · {} bytes{}", p.name, p.pid, reg.start, reg.size, if reg.pe_header { " · cabeçalho PE" } else { "" }), "event.category": "process", "event.action": "unbacked-executable-memory", "event.dataset": "memoria", "process.pid": p.pid, "process.name": p.name, "memory.address": reg.start, "memory.size": reg.size, "memory.preview": reg.preview, "artifact.suspicious": if reg.pe_header { "código injetado (PE sem arquivo)" } else { "memória gravável e executável" }, "observer.image": image}));
            }
            for module in &p.modules {
                let l = module.path.to_ascii_lowercase();
                if ["\\appdata\\", "\\temp\\", "\\users\\public\\", "\\programdata\\", "\\downloads\\"].iter().any(|d| l.contains(d)) {
                    lines.push(json!({"@timestamp": captured.clone(), "message": format!("Biblioteca carregada de pasta de usuário em {} (PID {}): {}", p.name, p.pid, module.path), "event.category": "library", "event.action": "loaded", "event.dataset": "memoria", "process.pid": p.pid, "process.name": p.name, "dll.path": module.path, "artifact.suspicious": "DLL fora das pastas do sistema", "observer.image": image}));
                }
            }
        }
        for k in &r.kernel_modules {
            let l = k.path.to_ascii_lowercase();
            if !l.contains("\\systemroot\\") && !l.contains("\\windows\\") && !l.starts_with("\\??\\c:\\windows") {
                lines.push(json!({"@timestamp": captured.clone(), "message": format!("Driver fora da pasta do Windows: {}", k.path), "event.category": "driver", "event.action": "loaded", "event.dataset": "memoria", "driver.path": k.path, "artifact.suspicious": "driver de local incomum", "observer.image": image}));
            }
        }
        if let Some((_, n)) = out.jsonl("memoria-processos.jsonl", lines)? {
            events += n;
        }
    }
    if let Some(ind) = &indicators {
        let lines = ind.0.iter().filter(|i| !i.common).take(200_000).map(|i| json!({"@timestamp": captured.clone(), "message": format!("{} na memória: {}", match i.kind { "url" => "Endereço web", "domain" => "Domínio", "ip" => "Endereço IP", "email" => "E-mail", "command" => "Linha de comando", "script" => "Script decodificado", _ => "Indicador" }, i.value), "event.category": "indicator", "event.action": i.kind, "event.dataset": "memoria", "indicator.type": i.kind, "indicator.value": i.value, "indicator.count": i.count, "indicator.note": i.note, "source.offset": i.first_offset, "observer.image": image}));
        if let Some((_, n)) = out.jsonl("memoria-indicadores.jsonl", lines)? {
            events += n;
        }
    }
    if let Memory::Minidump(md, _) = m {
        let lines: Vec<Value> = md.modules.iter().map(|module| json!({"@timestamp": module.timestamp, "message": format!("Módulo no minidump: {}", module.name), "event.category": "library", "event.action": "loaded", "event.dataset": "memoria", "dll.path": module.name, "dll.version": module.version, "dll.pdb": module.pdb, "process.pid": md.pid, "observer.image": image})).collect();
        if let Some((_, n)) = out.jsonl("minidump-modulos.jsonl", lines)? {
            events += n;
        }
    }
    out.finish()?;
    if events == 0 {
        return Err("Analise os processos ou procure indicadores antes de gerar os eventos.".into());
    }
    Ok(MemoryExport { root: out.root.display().to_string(), events, analysis: out.analysis.iter().map(|p| p.display().to_string()).collect() })
}

#[tauri::command]
pub async fn forensic_memory_export(app: tauri::AppHandle, token: String, operation_id: Option<String>) -> Result<MemoryExport, String> {
    crate::offload_operation(operation_id, move || reporting(app, || { let s = session(&token)?; forensic_memory_export_impl(&s) })).await?
}

/// Reads a range of a file of the image as text, for the page's viewer.
#[tauri::command]
pub async fn forensic_read(token: String, volume: usize, id: String, offset: u64, length: usize) -> Result<String, String> {
    crate::offload(move || {
        let s = session(&token)?;
        let f = filesystem(&s, volume)?;
        let src = f.open(id_of(&id)?, "")?;
        let b = read_some(src.as_ref(), offset, length.min(1 << 20)).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    })
    .await?
}

#[allow(dead_code)]
fn slice(src: &Shared, start: u64, len: u64) -> Slice {
    Slice::new(src.clone(), start, len)
}

#[cfg(test)]
mod fixtures {
    use super::*;

    /// Opens real memory files (LOGINSIGHT_FORENSIC_MEMORY, ';'-separated) and prints
    /// only counts, never their content.
    #[test]
    #[ignore]
    fn memory_files_open() {
        let list = std::env::var("LOGINSIGHT_FORENSIC_MEMORY").expect("LOGINSIGHT_FORENSIC_MEMORY");
        for path in list.split(';').filter(|p| !p.is_empty()) {
            let started = std::time::Instant::now();
            let m = open_path(Path::new(path), "memory").unwrap_or_else(|e| panic!("{path}: {e}"));
            let v = serde_json::to_value(forensic_memory_impl(&m).unwrap()).unwrap();
            let scan = forensic_memory_scan_impl(&m).unwrap();
            let mut kinds = std::collections::BTreeMap::new();
            for i in &scan.indicators {
                *kinds.entry(serde_json::to_value(i).unwrap()["kind"].as_str().unwrap_or("?").to_string()).or_insert(0usize) += 1;
            }
            let md = &v["minidump"];
            eprintln!(
                "{}: format={} ranges={} modules={} threads={} handles={} details={} indicators={:?} total={} in {:?}",
                Path::new(path).file_name().unwrap().to_string_lossy(),
                v["info"]["format"], v["info"]["ranges"].as_array().map(|r| r.len()).unwrap_or(0),
                md["modules"].as_array().map(|r| r.len()).unwrap_or(0), md["threads"], md["handles"].as_array().map(|r| r.len()).unwrap_or(0),
                md["details"].as_array().map(|r| r.len()).unwrap_or(0), kinds, scan.total, started.elapsed()
            );
            assert!(md["modules"].as_array().map(|r| !r.is_empty()).unwrap_or(false), "{path}: sem módulos");
        }
    }

    /// Real responses for the page's browser preview (scripts/preview/test-forensics.mjs).
    #[test]
    #[ignore]
    fn ui_fixtures() {
        let disk = std::env::var("LOGINSIGHT_FORENSIC_IMAGE").expect("LOGINSIGHT_FORENSIC_IMAGE");
        let work = PathBuf::from(std::env::var("LOGINSIGHT_FORENSIC_OUT_DIR").expect("LOGINSIGHT_FORENSIC_OUT_DIR"));
        let target = std::env::var("LOGINSIGHT_FORENSIC_FIXTURE").expect("LOGINSIGHT_FORENSIC_FIXTURE");
        let s = open_path(Path::new(&disk), "disk").unwrap();
        let _ = std::fs::remove_dir_all(output::root_for(&work, &s.name));
        *s.output.lock().unwrap() = Some(work.clone());
        let mut ov = serde_json::to_value(overview("disco", &s)).unwrap();
        ov["output"] = Value::Null;
        let fsinfo = filesystem(&s, 0).unwrap().info();
        let mut lists = serde_json::Map::new();
        let mut all = Vec::new();
        let mut queue = vec![(None::<String>, "root".to_string())];
        while let Some((dir, key)) = queue.pop() {
            let l = forensic_list_impl(&s, 0, dir).unwrap();
            for e in &l.entries {
                if e["dir"] == true && e["name"] != "." && !e["name"].as_str().unwrap().starts_with('$') {
                    queue.push((Some(e["id"].as_str().unwrap().to_string()), e["id"].as_str().unwrap().to_string()));
                }
                all.push(e.clone());
            }
            lists.insert(key, serde_json::to_value(&l).unwrap());
        }
        let found = forensic_find_impl(&s, 0, FindQuery { text: "history".into(), deleted_only: false, category: String::new(), limit: None }).unwrap();
        let deleted = forensic_find_impl(&s, 0, FindQuery { text: String::new(), deleted_only: true, category: String::new(), limit: None }).unwrap();
        let hives = forensic_find_impl(&s, 0, FindQuery { text: String::new(), deleted_only: false, category: "artifacts".into(), limit: None }).unwrap();
        let mut stats = serde_json::Map::new();
        for e in all.iter().chain(found.entries.iter()).chain(deleted.entries.iter()).chain(hives.entries.iter()) {
            let id = e["id"].as_str().unwrap().to_string();
            if let Ok(d) = forensic_stat_impl(&s, 0, id.clone(), None) {
                let mut d = serde_json::to_value(d).unwrap();
                // Keep the fixture small: the page shows the start of the preview anyway.
                if let Some(p) = d["preview"].as_str().filter(|p| p.len() > 3000) {
                    d["preview"] = Value::String(p.chars().take(3000).collect());
                }
                stats.insert(id, d);
            }
        }
        let system = hives.entries.iter().find(|e| e["path"].as_str().unwrap().ends_with("config\\SYSTEM")).unwrap()["id"].as_str().unwrap().to_string();
        let mut registry = serde_json::Map::new();
        for key in ["", "ControlSet001", "ControlSet001\\Services", "ControlSet001\\Services\\AtualizadorSvc", "ControlSet001\\Control", "ControlSet001\\Enum\\USBSTOR"] {
            registry.insert(key.to_string(), serde_json::to_value(forensic_registry_impl(&s, 0, system.clone(), key.into()).unwrap()).unwrap());
        }
        let history = found.entries.iter().find(|e| e["name"] == "History").unwrap()["id"].as_str().unwrap().to_string();
        let hash = forensic_hash_impl(&s, 0, history.clone()).unwrap();
        let verify = forensic_verify_impl(&s).unwrap();
        let extracted = forensic_extract_impl(&s, vec![ItemRef { volume: 0, id: history, stream: None }]).unwrap();
        let mut out = out_for(&s).unwrap();
        let opts: TriageOptions = serde_json::from_value(json!({})).unwrap();
        let vols = vec![Vol { index: 0, label: volume_label(&s, 0), fs: filesystem(&s, 0).unwrap() }];
        let triage = triage::run(&vols, &s.name, &mut out, &opts).unwrap();
        let Content::Disk { volumes, .. } = &s.content else { panic!() };
        let mut carved = carve_into(volumes[0].source.as_ref(), &filesystem(&s, 0).unwrap().free_ranges().unwrap(), super::super::carve::Kinds::logs_only(), "recuperados", "teste", &mut out, "Volume 1").unwrap();
        carved.found.truncate(40);
        // The preview reuses `triage` for the collection's own triage.
        let mut collected = serde_json::to_value(forensic_collect_impl(&s, &CollectOptions { carve: true }).unwrap()).unwrap();
        collected["triage"] = Value::Null;
        // memory
        let mem_path = work.join("sintetica.mem");
        std::fs::write(&mem_path, crate::forensics::memory::windows::tests::synthetic_memory()).unwrap();
        let m = open_path(&mem_path, "memory").unwrap();
        let mov = overview("memoria", &m);
        let mview = forensic_memory_impl(&m).unwrap();
        let mscan = forensic_memory_scan_impl(&m).unwrap();
        *m.output.lock().unwrap() = Some(work.clone());
        let mexport = forensic_memory_export_impl(&m).unwrap();
        let fixture = json!({
            "disk": { "overview": ov, "fs": {"0": fsinfo}, "lists": lists, "find": found, "deleted": deleted, "hives": hives, "stats": stats,
                      "registry": registry, "triage": triage, "carve": carved, "hash": hash, "verify": verify, "extract": extracted, "collect": collected },
            "memory": { "overview": mov, "view": mview, "scan": mscan, "export": mexport },
        });
        std::fs::write(&target, serde_json::to_string(&fixture).unwrap()).unwrap();
    }
}
