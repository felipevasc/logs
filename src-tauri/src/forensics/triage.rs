//! Triage of a disk image: finds logs and artifacts in every readable volume
//! (deleted ones included), extracts them with chain of custody and turns the
//! artifacts into events for the Análise.

use super::findings::{self, Finding};
use super::insight::{self, Insights};
use super::fs::{recovery, Entry, FileSystem};
use super::io::{read_some, Shared, Slice};
use super::output::{Origin, Out};
use super::registry::Hive;
use super::util::u64le;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TriageOptions {
    #[serde(default = "yes")]
    pub logs: bool,
    #[serde(default = "yes")]
    pub artifacts: bool,
    #[serde(default = "yes")]
    pub deleted: bool,
    /// none | focused | full
    #[serde(default = "focused")]
    pub timeline: String,
    #[serde(default = "yes")]
    pub usn: bool,
    /// Volume indexes; empty = all readable.
    #[serde(default)]
    pub volumes: Vec<usize>,
}
fn yes() -> bool {
    true
}
fn focused() -> String {
    "focused".into()
}

impl Default for TriageOptions {
    fn default() -> Self {
        TriageOptions { logs: true, artifacts: true, deleted: true, timeline: focused(), usn: true, volumes: Vec::new() }
    }
}

#[derive(Serialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TriageResult {
    pub root: String,
    pub files: u64,
    pub bytes: u64,
    pub events: u64,
    pub suspicious: u64,
    pub deleted_recovered: u64,
    pub analysis: Vec<String>,
    pub categories: Vec<(String, u64)>,
    pub outputs: Vec<(String, u64)>,
    pub highlights: Vec<Value>,
    pub host: Vec<(String, String, Option<String>)>,
    pub notes: Vec<String>,
    /// Stories, cited paths on disk, anti-forensic signals and the incident window.
    pub insights: Insights,
}

pub struct Vol {
    pub index: usize,
    pub label: String,
    pub fs: Arc<dyn FileSystem>,
}

/// What a path is, for triage. Logs go to the Análise as they are; artifacts are parsed.
pub fn classify(path: &str) -> Option<&'static str> {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let p = p.trim_start_matches('/');
    let name = p.rsplit('/').next().unwrap_or(p);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let under = |d: &str| p.starts_with(d);
    let users = under("users/") || under("documents and settings/");
    if ext == "evtx" {
        return Some("evtx");
    }
    if under("windows/system32/config/") || users || p.contains("/appcompat/programs/") {
        if (under("windows/system32/config/") && matches!(name, "system" | "software" | "sam" | "security" | "default")) || name == "ntuser.dat" || name == "usrclass.dat" || name == "amcache.hve" {
            return Some("hive");
        }
        if (name.starts_with("ntuser.dat.log") || name.starts_with("usrclass.dat.log") || name.starts_with("amcache.hve.log") || (under("windows/system32/config/") && (name.ends_with(".log1") || name.ends_with(".log2")))) && !p.contains("/txr/") {
            return Some("hive-log");
        }
    }
    if under("windows/prefetch/") && ext == "pf" {
        return Some("pf");
    }
    if ext == "wer" {
        return Some("wer");
    }
    if under("$recycle.bin/") && name.starts_with("$i") {
        return Some("recycle");
    }
    if ext == "lnk" && (p.contains("/recent/") || p.contains("/desktop/") || p.contains("/startup/")) {
        return Some("lnk");
    }
    if under("windows/system32/tasks/") && !name.contains('.') || (under("windows/system32/tasks/") && ext == "xml") {
        return Some("task");
    }
    if name == "history" && (p.contains("/google/chrome/user data/") || p.contains("/microsoft/edge/user data/") || p.contains("/bravesoftware/brave-browser/user data/") || p.contains("/opera software/") || p.contains("/.config/google-chrome/") || p.contains("/.config/chromium/")) {
        return Some("chromium");
    }
    if name == "places.sqlite" && p.contains("firefox") {
        return Some("firefox");
    }
    if name == "consolehost_history.txt" {
        return Some("pshistory");
    }
    if matches!(name, ".bash_history" | ".sh_history" | ".ash_history") {
        return Some("bash");
    }
    if name == ".zsh_history" {
        return Some("zsh");
    }
    if (under("var/log/") || under("var/run/") || under("run/")) && matches!(name, "wtmp" | "utmp" | "wtmp.1") {
        return Some("utmp");
    }
    if under("var/log/") && matches!(name, "btmp" | "btmp.1") {
        return Some("btmp");
    }
    if p == "etc/passwd" {
        return Some("passwd");
    }
    if p == "etc/crontab" || under("etc/cron.d/") || under("var/spool/cron/") {
        return Some("cron");
    }
    if (under("etc/systemd/system/") || p.contains("/.config/systemd/user/")) && (ext == "service" || ext == "timer") {
        return Some("systemd");
    }
    if p.ends_with(".ssh/authorized_keys") || p.ends_with(".ssh/authorized_keys2") {
        return Some("ssh-keys");
    }
    if p == "etc/hosts" || p == "windows/system32/drivers/etc/hosts" {
        return Some("hosts");
    }
    if matches!(p, "etc/os-release" | "usr/lib/os-release" | "etc/hostname" | "etc/timezone") {
        return Some("osinfo");
    }
    if under("var/log/") {
        if p.contains("/journal/") || matches!(name, "lastlog" | "faillog") {
            return None;
        }
        return Some("log");
    }
    let skip = ["windows/winsxs/", "windows/servicing/", "windows/logs/cbs/", "windows/softwaredistribution/", "windows/panther/", "$recycle.bin/", "program files/windowsapps/", "windows/systemapps/"];
    if skip.iter().any(|d| under(d)) {
        return None;
    }
    if under("inetpub/logs/") || under("windows/system32/logfiles/") || p == "windows/inf/setupapi.dev.log" || under("windows/debug/") {
        return (ext == "log" || ext == "txt" || ext.is_empty() || ext.parse::<u32>().is_ok()).then_some("log");
    }
    if matches!(ext, "log" | "jsonl" | "ndjson") || name.ends_with(".log.1") || name.ends_with(".log.gz") || (ext.parse::<u32>().is_ok() && name.contains(".log.")) {
        return Some("log");
    }
    None
}

/// Like [`classify`], for logical images (AD1): collected files keep their names
/// but not their places, so artifacts are recognised wherever they are.
pub fn classify_in(path: &str, logical: bool) -> Option<&'static str> {
    if let Some(k) = classify(path) {
        return Some(k);
    }
    if !logical {
        return None;
    }
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if ext == "pf" {
        return Some("pf");
    }
    if matches!(name, "system" | "software" | "sam" | "security" | "default" | "ntuser.dat" | "usrclass.dat" | "amcache.hve") {
        return Some("hive");
    }
    if name.starts_with("$i") && name.len() > 2 && name != "$i30" {
        return Some("recycle");
    }
    if ext == "lnk" {
        return Some("lnk");
    }
    if matches!(name, "wtmp" | "utmp" | "wtmp.1") {
        return Some("utmp");
    }
    if matches!(name, "btmp" | "btmp.1") {
        return Some("btmp");
    }
    if name == "places.sqlite" {
        return Some("firefox");
    }
    None
}

fn is_log(kind: &str) -> bool {
    matches!(kind, "evtx" | "log" | "pf" | "wer")
}

const LABELS: [(&str, &str); 22] = [
    ("evtx", "Logs de eventos do Windows"),
    ("log", "Logs em texto"),
    ("hive", "Registro do Windows"),
    ("hive-log", "Logs de transação do registro"),
    ("pf", "Prefetch"),
    ("wer", "Relatórios de erro (WER)"),
    ("recycle", "Lixeira"),
    ("lnk", "Atalhos recentes"),
    ("task", "Tarefas agendadas"),
    ("chromium", "Histórico Chrome/Edge"),
    ("firefox", "Histórico Firefox"),
    ("pshistory", "Histórico do PowerShell"),
    ("bash", "Histórico do shell"),
    ("zsh", "Histórico do zsh"),
    ("utmp", "Sessões Linux (wtmp)"),
    ("btmp", "Falhas de logon Linux (btmp)"),
    ("passwd", "Contas Linux"),
    ("cron", "Cron"),
    ("systemd", "Serviços systemd"),
    ("ssh-keys", "Chaves SSH autorizadas"),
    ("hosts", "Arquivo hosts"),
    ("osinfo", "Identificação do sistema"),
];

pub fn label_of(kind: &str) -> &'static str {
    LABELS.iter().find(|(k, _)| *k == kind).map(|(_, l)| *l).unwrap_or("Outros")
}

fn recoverable(e: &Entry) -> bool {
    e.readable && !matches!(e.recovery, Some(recovery::OVERWRITTEN) | Some(recovery::NAME_ONLY) | Some(recovery::EMPTY))
}

fn user_of(path: &str) -> String {
    let parts: Vec<&str> = path.split(['\\', '/']).collect();
    for (i, p) in parts.iter().enumerate() {
        if p.eq_ignore_ascii_case("Users") || p.eq_ignore_ascii_case("home") || p.eq_ignore_ascii_case("Documents and Settings") {
            if let Some(u) = parts.get(i + 1) {
                return u.to_string();
            }
        }
    }
    if parts.first().map(|p| p.eq_ignore_ascii_case("root")).unwrap_or(false) {
        return "root".into();
    }
    String::new()
}

/// The written part at the end of `$UsnJrnl:$J` (the rest is sparse).
fn usn_tail(src: &Shared) -> Option<(u64, u64)> {
    let len = src.len();
    if len == 0 {
        return None;
    }
    const STEP: u64 = 1 << 20;
    let mut start = len - (len % STEP);
    if start == len {
        start = len.saturating_sub(STEP);
    }
    let mut first = None;
    let mut scanned = 0u64;
    loop {
        let n = (len - start).min(STEP) as usize;
        let block = read_some(src.as_ref(), start, n.min((len - start) as usize)).ok()?;
        if block.iter().all(|&b| b == 0) {
            break;
        }
        first = Some(start);
        scanned += STEP;
        if start == 0 || scanned > 4 << 30 {
            break;
        }
        start -= STEP;
    }
    let s = first?;
    Some((s, len - s))
}

struct Ctx<'a> {
    out: &'a mut Out,
    findings: Vec<(Finding, String, bool)>,
    counts: BTreeMap<&'static str, u64>,
    notes: Vec<String>,
    temp: PathBuf,
    deleted_recovered: u64,
    /// Live event logs extracted: (path in the image, copy).
    evtx: Vec<(String, PathBuf)>,
}

pub fn run(vols: &[Vol], image: &str, out: &mut Out, opts: &TriageOptions) -> Result<TriageResult, String> {
    let temp = std::env::temp_dir().join(format!("loginsight-forense-{}", uuid::Uuid::new_v4().simple()));
    let mut cx = Ctx { out, findings: Vec::new(), counts: BTreeMap::new(), notes: Vec::new(), temp: temp.clone(), deleted_recovered: 0, evtx: Vec::new() };
    let mut collector = insight::Collector::default();
    let mut timeline = if opts.timeline != "none" { Some(Vec::<Value>::new()) } else { None };
    let mut timeline_n = 0u64;
    let mut timeline_files: Vec<(PathBuf, u64)> = Vec::new();
    let mut deleted_events: Vec<Value> = Vec::new();
    for v in vols {
        if !opts.volumes.is_empty() && !opts.volumes.contains(&v.index) {
            continue;
        }
        let info = v.fs.info();
        let logical = info.kind == "AD1";
        collector.volume(v.index, &v.label, &info.kind);
        let total = info.entries as usize;
        let mut targets: Vec<(Entry, String, &'static str)> = Vec::new();
        let mut usn: Option<Entry> = None;
        let mut seen = 0usize;
        crate::operations::report_progress("triagem", "triage-walk", "Percorrendo os arquivos", 0, total.max(1), "itens", 0);
        v.fs.walk(&mut |e, path| {
            seen += 1;
            if seen % 20_000 == 0 {
                crate::operations::report_progress("triagem", "triage-walk", "Percorrendo os arquivos", seen, total.max(seen), "itens", targets.len());
            }
            collector.see(v.index, e, path);
            if e.dir {
                return true;
            }
            if info.kind == "NTFS" && !e.deleted && path.eq_ignore_ascii_case("$Extend\\$UsnJrnl") {
                usn = Some(e.clone());
            }
            if let Some(kind) = classify_in(path, logical) {
                if (!e.deleted || (opts.deleted && recoverable(e))) && (if is_log(kind) { opts.logs } else { opts.artifacts }) {
                    targets.push((e.clone(), path.to_string(), kind));
                }
            }
            if e.deleted && opts.deleted && deleted_events.len() < 200_000 {
                let t = e.changed.clone().or(e.modified.clone()).or(e.created.clone());
                deleted_events.push(json!({
                    "@timestamp": t,
                    "message": format!("Arquivo apagado: {path}"),
                    "event.category": "file", "event.action": "deleted-entry", "event.dataset": "forense",
                    "file.path": path, "file.size": e.size, "file.recovery": e.recovery.unwrap_or("-"),
                    "file.origin": e.origin, "file.created": e.created, "file.mtime": e.modified,
                    "file.flags": e.flags.join(", "), "source.volume": v.index, "observer.image": image,
                }));
            }
            if let Some(t) = timeline.as_mut() {
                let lower = path.to_ascii_lowercase().replace('\\', "/");
                let focus = opts.timeline == "full" || e.deleted || !e.flags.is_empty() || ["users/", "home/", "root/", "tmp/", "var/tmp/", "dev/shm/", "windows/temp/", "programdata/", "$recycle.bin/", "perflogs/", "inetpub/wwwroot/", "var/www/"].iter().any(|d| lower.starts_with(d)) || lower.ends_with(".ps1") || lower.ends_with(".bat") || lower.ends_with(".vbs") || lower.ends_with(".hta");
                if focus && timeline_n < 5_000_000 {
                    for (action, time) in [("created", &e.created), ("modified", &e.modified)] {
                        let Some(time) = time else { continue };
                        if action == "modified" && e.created.as_ref() == Some(time) {
                            continue;
                        }
                        t.push(json!({
                            "@timestamp": time,
                            "message": format!("Arquivo {}{}: {path}", if action == "created" { "criado" } else { "modificado" }, if e.deleted { " (apagado depois)" } else { "" }),
                            "event.category": "file", "event.action": action, "event.dataset": "forense",
                            "file.path": path, "file.size": e.size, "file.deleted": e.deleted, "file.flags": e.flags.join(", "),
                            "file.origin": e.origin, "source.volume": v.index, "observer.image": image,
                        }));
                        timeline_n += 1;
                    }
                }
                if t.len() >= 250_000 {
                    let name = format!("linha-do-tempo-{}.jsonl", timeline_files.len() + 1);
                    if let Ok(Some(p)) = cx.out.jsonl(&name, t.drain(..)) {
                        timeline_files.push(p);
                    }
                }
            }
            true
        })?;
        // Extraction and parsing.
        let total_bytes: u64 = targets.iter().map(|t| t.0.size).sum();
        let mut done = 0u64;
        for (i, (e, path, kind)) in targets.iter().enumerate() {
            crate::operations::check()?;
            crate::operations::report_progress("triagem", "triage-extract", "Extraindo logs e artefatos", (done >> 20) as usize, (total_bytes >> 20).max(1) as usize, "MB", i);
            if let Err(err) = take(&mut cx, v, e, path, kind, image, &mut |n| done += n) {
                cx.notes.push(format!("{path}: {err}"));
            }
        }
        if let (Some(e), true) = (usn, opts.usn) {
            match v.fs.open(e.id, "$J") {
                Ok(src) => {
                    if let Some((start, len)) = usn_tail(&src) {
                        let slice = Slice::new(src.clone(), start, len);
                        let dest = cx.out.place("arquivos", &[&v.label, "$Extend", "$UsnJrnl-$J.usn"]);
                        let origin = Origin { volume: Some(v.index), path: format!("{}\\$Extend\\$UsnJrnl:$J", v.label), note: Some(format!("parte gravada do diário (a partir do byte {start})")), ..Default::default() };
                        let dest = cx.out.copy(&slice, dest, &origin, &mut |_| {})?;
                        cx.out.analysis.push(dest);
                        *cx.counts.entry("usn").or_default() += 1;
                    }
                }
                Err(err) => cx.notes.push(format!("Diário USN: {err}")),
            }
        }
    }
    let _ = std::fs::remove_dir_all(&temp);
    collector.evtx = std::mem::take(&mut cx.evtx);
    let insights = insight::build(&cx.findings, vols, &collector)?;
    // Host name for every event.
    let host = cx.findings.iter().find(|(f, _, _)| f.action == "computer-name").and_then(|(f, _, _)| f.fields.get("host.name").cloned());
    let mut host_facts = Vec::new();
    for (f, _, _) in &cx.findings {
        if f.category == "host" {
            host_facts.push((f.action.to_string(), f.message.clone(), f.time.clone()));
        }
    }
    let suspicious = cx.findings.iter().filter(|(f, _, _)| f.suspicious.is_some()).count() as u64;
    let mut highlights = Vec::new();
    let mut lines = Vec::with_capacity(cx.findings.len());
    for (f, source, deleted) in &cx.findings {
        let mut v = f.to_json(source);
        let m = v.as_object_mut().unwrap();
        m.insert("event.dataset".into(), json!("forense"));
        m.insert("observer.image".into(), json!(image));
        if *deleted {
            m.insert("file.deleted".into(), json!(true));
        }
        if let Some(h) = &host {
            m.entry("host.name").or_insert(h.clone());
        }
        if f.suspicious.is_some() && highlights.len() < 200 {
            highlights.push(v.clone());
        }
        lines.push(v);
    }
    let mut outputs = Vec::new();
    let events = lines.len() as u64;
    if let Some((p, n)) = cx.out.jsonl("artefatos.jsonl", lines)? {
        outputs.push((p.display().to_string(), n));
    }
    let mut deleted_n = 0;
    if let Some(h) = &host {
        for d in deleted_events.iter_mut() {
            d.as_object_mut().unwrap().insert("host.name".into(), h.clone());
        }
    }
    if let Some((p, n)) = cx.out.jsonl("apagados.jsonl", deleted_events)? {
        deleted_n = n;
        outputs.push((p.display().to_string(), n));
    }
    if let Some((p, n)) = cx.out.jsonl("conclusoes.jsonl", conclusion_events(&insights, image, host.as_ref()))? {
        outputs.push((p.display().to_string(), n));
    }
    if let Ok(text) = serde_json::to_vec_pretty(&insights) {
        let dest = cx.out.root.join("_loginsight").join("conclusoes.json");
        let origin = Origin { path: "_loginsight/conclusoes.json".into(), note: Some("Conclusões da triagem: histórias, caminhos citados, sinais e janela do incidente".into()), ..Default::default() };
        cx.out.write(dest, &text, &origin)?;
    }
    if let Some(t) = timeline {
        let name = if timeline_files.is_empty() { "linha-do-tempo.jsonl".to_string() } else { format!("linha-do-tempo-{}.jsonl", timeline_files.len() + 1) };
        if let Some(p) = cx.out.jsonl(&name, t)? {
            timeline_files.push(p);
        }
    }
    for (p, n) in timeline_files {
        outputs.push((p.display().to_string(), n));
    }
    if timeline_n >= 5_000_000 {
        cx.notes.push("A linha do tempo parou em 5 milhões de eventos.".into());
    }
    cx.out.finish()?;
    let mut categories: Vec<(String, u64)> = cx.counts.iter().map(|(k, n)| (label_of(k).to_string(), *n)).collect();
    categories.sort_by(|a, b| b.1.cmp(&a.1));
    let _ = deleted_n;
    Ok(TriageResult {
        root: cx.out.root.display().to_string(),
        files: cx.out.files,
        bytes: cx.out.bytes,
        events,
        suspicious,
        deleted_recovered: cx.deleted_recovered,
        analysis: cx.out.analysis.iter().map(|p| p.display().to_string()).collect(),
        categories,
        outputs,
        highlights,
        host: host_facts,
        notes: cx.notes,
        insights,
    })
}

/// Conclusions as events for the Análise: one per story worth attention, per
/// signal and for the incident window.
fn conclusion_events(i: &Insights, image: &str, host: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let mut base = |mut v: Value| {
        let m = v.as_object_mut().unwrap();
        m.insert("event.dataset".into(), json!("forense"));
        m.insert("observer.image".into(), json!(image));
        if let Some(h) = host {
            m.insert("host.name".into(), h.clone());
        }
        out.push(v);
    };
    if let Some(w) = &i.window {
        base(json!({"@timestamp": w.start, "message": format!("Janela provável do incidente: {} → {} ({} eventos: {})", w.start, w.end, w.count, w.reasons.iter().map(|(l, n)| format!("{l} {n}")).collect::<Vec<_>>().join(", ")), "event.category": "conclusion", "event.action": "incident-window", "event.end": w.end, "artifact.suspicious": "janela provável do incidente"}));
    }
    for s in i.stories.iter().filter(|s| s.attention != "baixa") {
        let mut v = json!({"@timestamp": s.first, "message": format!("{}: {}", s.title, s.summary), "event.category": "conclusion", "event.action": "story", "conclusion.kind": s.kind, "conclusion.attention": s.attention, "conclusion.roles": s.roles.iter().map(|r| insight::role_label(r)).collect::<Vec<_>>().join(", "), "conclusion.sources": s.sources, "conclusion.subject": s.subject});
        if !s.reasons.is_empty() {
            v["artifact.suspicious"] = json!(s.reasons.join(", "));
        }
        if s.kind == "file" {
            v["file.path"] = json!(s.subject);
        }
        base(v);
    }
    for g in &i.signals {
        base(json!({"@timestamp": g.time, "message": format!("{}: {}", g.title, g.detail), "event.category": "conclusion", "event.action": g.kind, "conclusion.severity": g.severity, "event.end": g.end, "artifact.suspicious": if g.severity == "baixa" { Value::Null } else { json!(g.title) }}));
    }
    out
}

fn take(cx: &mut Ctx, v: &Vol, e: &Entry, path: &str, kind: &'static str, image: &str, progress: &mut dyn FnMut(u64)) -> Result<(), String> {
    let src = v.fs.open(e.id, "")?;
    if kind == "evtx" && !e.deleted {
        // Logs that never received a record (most of the 300+ channels) are skipped.
        let head = read_some(src.as_ref(), 0, 32).map_err(|e| e.to_string())?;
        if head.starts_with(b"ElfFile\0") && u64le(&head, 24) <= 1 && e.size <= 69_632 {
            return Ok(());
        }
    }
    let mut parts: Vec<&str> = vec![&v.label];
    parts.extend(path.split(['\\', '/']));
    let dest = cx.out.place(if e.deleted { "apagados" } else { "arquivos" }, &parts);
    let origin = Origin { volume: Some(v.index), path: format!("{}\\{}", v.label, path), deleted: e.deleted, recovery: e.recovery, modified: e.modified.clone(), created: e.created.clone(), ..Default::default() };
    let dest = cx.out.copy(src.as_ref(), dest, &origin, progress)?;
    *cx.counts.entry(kind).or_default() += 1;
    if e.deleted {
        cx.deleted_recovered += 1;
    }
    if is_log(kind) {
        if kind == "evtx" && !e.deleted {
            cx.evtx.push((format!("{}\\{}", v.label, path), dest.clone()));
        }
        cx.out.analysis.push(dest.clone());
        return Ok(());
    }
    let deleted = e.deleted;
    let mut found: Vec<Finding> = Vec::new();
    let read = |limit: u64| -> Result<Vec<u8>, String> {
        if e.size > limit {
            return Err(format!("grande demais para leitura ({} bytes)", e.size));
        }
        std::fs::read(&dest).map_err(|e| e.to_string())
    };
    let user = user_of(path);
    match kind {
        "hive" => {
            let hive = Hive::parse(read(2 << 30)?)?;
            if hive.dirty {
                cx.notes.push(format!("{path}: colmeia com alterações pendentes nos .LOG1/.LOG2 (não aplicadas; os logs foram extraídos junto)."));
            }
            findings::registry(&hive, &findings::hive_kind(path), &mut found);
        }
        "recycle" => {
            if let Some((orig, size, t)) = findings::recycle(&read(64 << 10)?) {
                let r_name = path.rsplit(['\\', '/']).next().unwrap_or("").replacen("$I", "$R", 1);
                let sid = path.split(['\\', '/']).nth(1).unwrap_or("").to_string();
                found.push(Finding::new(t, "file", "recycle-bin", format!("Enviado para a Lixeira: {orig}")).with("file.path", orig.clone()).with("file.size", size).with("file.recycle_name", r_name).with("user.id", sid).flag(findings::suspicious_command(&orig).filter(|_| [".exe", ".ps1", ".bat", ".dll", ".vbs", ".hta", ".evtx", ".zip", ".7z", ".rar"].iter().any(|x| orig.to_ascii_lowercase().ends_with(x))).map(|_| "arquivo sensível apagado".to_string()).or_else(|| orig.to_ascii_lowercase().ends_with(".evtx").then(|| "log de eventos apagado".to_string()))));
            }
        }
        "lnk" => {
            if let Some(f) = findings::lnk(&read(16 << 20)?) {
                found.push(f.with("user.name", user.clone()).with("file.lnk_path", path));
            }
        }
        "task" => {
            let name = path.split(['\\', '/']).skip(3).collect::<Vec<_>>().join("\\");
            if let Some(f) = findings::task_xml(&name, &read(16 << 20)?) {
                found.push(f);
            }
        }
        "chromium" | "firefox" => {
            let browser = if kind == "firefox" {
                "Firefox"
            } else if path.to_ascii_lowercase().contains("edge") {
                "Edge"
            } else if path.to_ascii_lowercase().contains("brave") {
                "Brave"
            } else if path.to_ascii_lowercase().contains("opera") {
                "Opera"
            } else {
                "Chrome"
            };
            std::fs::create_dir_all(&cx.temp).map_err(|e| e.to_string())?;
            let tmp = cx.temp.join(format!("{}-{}", e.id, path.rsplit(['\\', '/']).next().unwrap_or("db")));
            std::fs::copy(&dest, &tmp).map_err(|e| e.to_string())?;
            // The write-ahead log keeps the most recent visits: bring it along.
            if let Ok(siblings) = v.fs.list(e.parent) {
                let base = path.rsplit(['\\', '/']).next().unwrap_or("");
                for s in siblings.iter().filter(|s| !s.deleted && s.name.eq_ignore_ascii_case(&format!("{base}-wal"))) {
                    if let Ok(wal) = v.fs.open(s.id, "") {
                        let wal_dest = cx.out.place("arquivos", &[&v.label, &format!("{}-wal", path)]);
                        let o = Origin { volume: Some(v.index), path: format!("{}\\{}-wal", v.label, path), modified: s.modified.clone(), ..Default::default() };
                        if let Ok(p) = cx.out.copy(wal.as_ref(), wal_dest, &o, &mut |_| {}) {
                            let _ = std::fs::copy(&p, tmp.with_file_name(format!("{}-wal", tmp.file_name().unwrap().to_string_lossy())));
                        }
                    }
                }
            }
            if let Err(err) = findings::browser(&tmp, browser, &user, &mut found) {
                cx.notes.push(format!("{path}: {err}"));
            }
        }
        "pshistory" | "bash" | "zsh" => {
            let text = String::from_utf8_lossy(&read(256 << 20)?).into_owned();
            let shell = match kind {
                "pshistory" => "PowerShell",
                "zsh" => "zsh",
                _ => "bash",
            };
            findings::history(&text, shell, &user, e.modified.clone(), &mut found);
        }
        "utmp" | "btmp" => findings::utmp(&read(1 << 30)?, kind == "btmp", &mut found),
        "passwd" => findings::passwd(&String::from_utf8_lossy(&read(16 << 20)?), &mut found),
        "cron" => {
            for line in String::from_utf8_lossy(&read(4 << 20)?).lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') || (l.contains('=') && !l.contains(' ')) {
                    continue;
                }
                found.push(Finding::new(e.modified.clone(), "persistence", "cron", format!("Agendamento cron ({path}): {l}")).with("process.command_line", l).with("file.path", path).flag(findings::suspicious_command(l)));
            }
        }
        "systemd" => {
            let text = String::from_utf8_lossy(&read(1 << 20)?).into_owned();
            let exec: Vec<&str> = text.lines().filter_map(|l| l.trim().strip_prefix("ExecStart=")).collect();
            let cmd = exec.join(" ; ");
            found.push(Finding::new(e.modified.clone().or(e.created.clone()), "persistence", "systemd", format!("Serviço systemd {}: {cmd}", path.rsplit('/').next().unwrap_or(path))).with("service.name", path.rsplit('/').next().unwrap_or(path)).with("process.command_line", cmd.clone()).flag(findings::suspicious_command(&cmd)));
        }
        "ssh-keys" => {
            for line in String::from_utf8_lossy(&read(1 << 20)?).lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                let comment = l.split_whitespace().skip_while(|w| !w.starts_with("ssh-") && !w.starts_with("ecdsa-") && !w.starts_with("sk-")).nth(2).unwrap_or("");
                let ty = l.split_whitespace().find(|w| w.starts_with("ssh-") || w.starts_with("ecdsa-") || w.starts_with("sk-")).unwrap_or("");
                found.push(Finding::new(e.modified.clone(), "persistence", "ssh-authorized-key", format!("Chave SSH autorizada para {user}: {ty} {comment}")).with("user.name", user.clone()).with("ssh.key_type", ty).with("ssh.key_comment", comment).with("ssh.options", if l.starts_with("ssh-") || l.starts_with("ecdsa-") { "" } else { l.split_whitespace().next().unwrap_or("") }));
            }
        }
        "hosts" => {
            for line in String::from_utf8_lossy(&read(4 << 20)?).lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                let mut w = l.split_whitespace();
                let (Some(ip), Some(name)) = (w.next(), w.next()) else { continue };
                if matches!(name, "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "ip6-allnodes" | "ip6-allrouters" | "ip6-localnet" | "ip6-mcastprefix") || name.starts_with("localhost") {
                    continue;
                }
                let odd = ["microsoft", "windowsupdate", "defender", "kaspersky", "eset", "symantec", "sophos", "avast", "mcafee", "bitdefender", "crowdstrike", "sentinelone"].iter().any(|k| name.contains(k));
                found.push(Finding::new(e.modified.clone(), "network", "hosts-entry", format!("Entrada no arquivo hosts: {name} → {ip}")).with("dns.question.name", name).with("dns.answer", ip).flag(odd.then(|| "bloqueio/desvio de domínio de segurança".to_string())));
            }
        }
        "osinfo" => {
            let text = String::from_utf8_lossy(&read(1 << 20)?).into_owned();
            if path.ends_with("hostname") {
                let h = text.trim();
                if !h.is_empty() {
                    found.push(Finding::new(None, "host", "computer-name", format!("Nome do computador: {h}")).with("host.name", h));
                }
            } else if path.ends_with("timezone") {
                found.push(Finding::new(None, "host", "time-zone", format!("Fuso horário: {}", text.trim())).with("host.timezone", text.trim()));
            } else if let Some(name) = text.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")) {
                let name = name.trim_matches('"');
                found.push(Finding::new(None, "host", "os", format!("Sistema: {name}")).with("host.os.name", name));
            }
        }
        _ => {}
    }
    let source = format!("{}\\{}", v.label, path);
    for f in found {
        cx.findings.push((f, source.clone(), deleted));
    }
    let _ = image;
    Ok(())
}

/// Copies chosen entries (folders recursively) to `arquivos/` or `apagados/`.
pub fn extract(vol: &Vol, ids: &[(u64, String)], out: &mut Out) -> Result<Vec<String>, String> {
    let mut written = Vec::new();
    let logical = vol.fs.info().kind == "AD1";
    // Folders are expanded first, so the copy can report how much is left.
    let mut stack: Vec<(u64, String, usize)> = ids.iter().map(|(id, s)| (*id, s.clone(), 0)).collect();
    let mut files = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while let Some((id, stream, depth)) = stack.pop() {
        crate::operations::check()?;
        if !seen.insert((id, stream.clone())) {
            continue;
        }
        let e = vol.fs.stat(id)?;
        if e.dir {
            if depth < 64 {
                for c in vol.fs.list(id)? {
                    if c.name != "." && c.name != ".." {
                        stack.push((c.id, String::new(), depth + 1));
                    }
                }
            }
            continue;
        }
        if !e.readable && e.deleted {
            continue;
        }
        files.push((id, stream, e));
    }
    let total: u64 = files.iter().map(|(_, s, e)| if s.is_empty() { e.size } else { e.streams.iter().find(|x| &x.name == s).map(|x| x.size).unwrap_or(0) }).sum();
    let mut done = 0u64;
    for (id, stream, e) in files {
        crate::operations::check()?;
        crate::operations::report_progress("imagem", "extract", "Extraindo arquivos", (done >> 20) as usize, (total >> 20).max(1) as usize, "MB", 0);
        let path = vol.fs.path(id);
        let src = vol.fs.open(id, &stream)?;
        done += src.len();
        let mut parts: Vec<&str> = vec![&vol.label];
        parts.extend(path.split(['\\', '/']));
        let mut name_owned = String::new();
        if !stream.is_empty() {
            name_owned = format!("{}_{}", parts.pop().unwrap_or(""), stream);
            parts.push(&name_owned);
        }
        let dest = out.place(if e.deleted { "apagados" } else { "arquivos" }, &parts);
        let origin = Origin { volume: Some(vol.index), path: if stream.is_empty() { format!("{}\\{}", vol.label, path) } else { format!("{}\\{}:{}", vol.label, path, stream) }, deleted: e.deleted, recovery: e.recovery, modified: e.modified.clone(), created: e.created.clone(), ..Default::default() };
        let dest = out.copy(src.as_ref(), dest, &origin, &mut |_| {})?;
        // What the Análise reads as it is: logs, Prefetch, WER, USN, PCAP…
        let readable_by_analysis = super::kind::by_name(&e.name).map(|k| super::kind::kind(k).analysis).unwrap_or(false);
        if stream.is_empty() && (classify_in(&path, logical).map(is_log).unwrap_or(false) || readable_by_analysis) {
            out.analysis.push(dest.clone());
        }
        written.push(dest.display().to_string());
        let _ = &name_owned;
    }
    out.finish()?;
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_classified() {
        assert_eq!(classify("Windows\\System32\\winevt\\Logs\\Security.evtx"), Some("evtx"));
        assert_eq!(classify("Windows\\System32\\config\\SYSTEM"), Some("hive"));
        assert_eq!(classify("Windows\\System32\\config\\SYSTEM.LOG1"), Some("hive-log"));
        assert_eq!(classify("Users\\ana\\NTUSER.DAT"), Some("hive"));
        assert_eq!(classify("$Recycle.Bin\\S-1-5-21-1\\$IABC123.txt"), Some("recycle"));
        assert_eq!(classify("Users\\ana\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\History"), Some("chromium"));
        assert_eq!(classify("var/log/auth.log"), Some("log"));
        assert_eq!(classify("var/log/wtmp"), Some("utmp"));
        assert_eq!(classify("var/log/journal/x/system.journal"), None);
        assert_eq!(classify("root/.bash_history"), Some("bash"));
        assert_eq!(classify("Windows\\WinSxS\\x.log"), None);
        assert_eq!(classify("inetpub\\logs\\LogFiles\\W3SVC1\\u_ex240101.log"), Some("log"));
        assert_eq!(classify("Windows\\System32\\Tasks\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"), Some("task"));
        assert_eq!(user_of("Users\\ana\\AppData\\x"), "ana");
        assert_eq!(user_of("home/joao/.bash_history"), "joao");
    }
}
