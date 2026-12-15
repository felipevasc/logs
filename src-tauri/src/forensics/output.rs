//! The working folder of one image: extracted files keep their original tree,
//! every file written is hashed and recorded in the chain of custody, and the
//! findings go to `_loginsight/*.jsonl` for the Análise.

use super::io::{read_some, Source};
use super::util::safe_component;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

pub struct Out {
    pub root: PathBuf,
    image: String,
    custody: BufWriter<File>,
    pub analysis: Vec<PathBuf>,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Default, Clone)]
pub struct Origin {
    pub volume: Option<usize>,
    pub path: String,
    pub deleted: bool,
    pub recovery: Option<&'static str>,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub note: Option<String>,
    pub offset: Option<u64>,
}

pub fn now_iso() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// `<chosen>/LogInsight - <image name>`
pub fn root_for(base: &Path, image: &str) -> PathBuf {
    base.join(format!("LogInsight - {}", safe_component(image)))
}

impl Out {
    pub fn open(base: &Path, image: &str, describe: Value) -> Result<Out, String> {
        let root = root_for(base, image);
        fs::create_dir_all(root.join("_loginsight")).map_err(|e| format!("Não foi possível criar a pasta de saída: {e}"))?;
        let path = root.join("_loginsight").join("cadeia-de-custodia.jsonl");
        let fresh = !path.exists();
        let custody = OpenOptions::new().create(true).append(true).open(&path).map_err(|e| e.to_string())?;
        let mut out = Out { root, image: image.to_string(), custody: BufWriter::new(custody), analysis: Vec::new(), files: 0, bytes: 0 };
        if fresh {
            let mut line = json!({"@timestamp": now_iso(), "message": format!("Início do trabalho sobre {image}"), "event.category": "custody", "event.action": "opened", "source.image": image});
            if let (Value::Object(m), Value::Object(d)) = (&mut line, describe) {
                m.extend(d);
            }
            out.custody_line(line)?;
        }
        Ok(out)
    }

    pub fn custody_line(&mut self, v: Value) -> Result<(), String> {
        serde_json::to_writer(&mut self.custody, &v).map_err(|e| e.to_string())?;
        self.custody.write_all(b"\n").map_err(|e| e.to_string())?;
        self.custody.flush().map_err(|e| e.to_string())
    }

    /// A free path under `root` from original components (no overwrite).
    pub fn place(&self, area: &str, parts: &[&str]) -> PathBuf {
        let mut p = self.root.join(area);
        let n = parts.len();
        for (i, c) in parts.iter().enumerate() {
            if c.is_empty() || *c == "." || *c == ".." {
                continue;
            }
            let safe = safe_component(c);
            if i + 1 < n {
                p.push(safe);
            } else {
                p.push(&safe);
            }
        }
        if !p.exists() {
            return p;
        }
        let stem = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let ext = p.extension().map(|s| format!(".{}", s.to_string_lossy())).unwrap_or_default();
        for k in 2.. {
            let c = p.with_file_name(format!("{stem} ({k}){ext}"));
            if !c.exists() {
                return c;
            }
        }
        unreachable!()
    }

    fn record(&mut self, dest: &Path, size: u64, sha: String, origin: &Origin) -> Result<(), String> {
        let rel = dest.strip_prefix(&self.root).unwrap_or(dest).to_string_lossy().replace('\\', "/");
        let mut v = json!({
            "@timestamp": now_iso(),
            "message": format!("{} {}", if origin.offset.is_some() { "Recuperado" } else if origin.deleted { "Extraído (apagado)" } else { "Extraído" }, origin.path),
            "event.category": "custody",
            "event.action": if origin.offset.is_some() { "carved" } else { "extracted" },
            "source.image": self.image,
            "file.path": origin.path,
            "file.output": rel,
            "file.size": size,
            "file.hash.sha256": sha,
            "file.deleted": origin.deleted,
        });
        let m = v.as_object_mut().unwrap();
        if let Some(i) = origin.volume {
            m.insert("source.volume".into(), json!(i));
        }
        if let Some(r) = origin.recovery {
            m.insert("file.recovery".into(), json!(r));
        }
        if let Some(t) = &origin.modified {
            m.insert("file.mtime".into(), json!(t));
        }
        if let Some(t) = &origin.created {
            m.insert("file.created".into(), json!(t));
        }
        if let Some(o) = origin.offset {
            m.insert("source.offset".into(), json!(o));
        }
        if let Some(n) = &origin.note {
            m.insert("file.note".into(), json!(n));
        }
        self.custody_line(v)?;
        self.files += 1;
        self.bytes += size;
        Ok(())
    }

    /// Streams `src` to `dest`, hashing on the way.
    pub fn copy(&mut self, src: &dyn Source, dest: PathBuf, origin: &Origin, progress: &mut dyn FnMut(u64)) -> Result<PathBuf, String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let file = File::create(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
        let mut w = BufWriter::with_capacity(1 << 20, file);
        let mut h = Sha256::new();
        let len = src.len();
        let mut off = 0u64;
        while off < len {
            crate::operations::check()?;
            let chunk = read_some(src, off, ((len - off) as usize).min(4 << 20)).map_err(|e| format!("{}: {e}", origin.path))?;
            if chunk.is_empty() {
                break;
            }
            h.update(&chunk);
            w.write_all(&chunk).map_err(|e| e.to_string())?;
            off += chunk.len() as u64;
            progress(chunk.len() as u64);
        }
        let file = w.into_inner().map_err(|e| e.to_string())?;
        set_mtime(&file, origin.modified.as_deref());
        drop(file);
        self.record(&dest, off, hex(&h.finalize()), origin)?;
        Ok(dest)
    }

    pub fn write(&mut self, dest: PathBuf, bytes: &[u8], origin: &Origin) -> Result<PathBuf, String> {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&dest, bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
        self.record(&dest, bytes.len() as u64, hex(&Sha256::digest(bytes)), origin)?;
        Ok(dest)
    }

    /// Writes `_loginsight/<name>` (JSON lines) and marks it for the Análise.
    pub fn jsonl(&mut self, name: &str, lines: impl IntoIterator<Item = Value>) -> Result<Option<(PathBuf, u64)>, String> {
        let path = self.root.join("_loginsight").join(name);
        let file = File::create(&path).map_err(|e| e.to_string())?;
        let mut w = BufWriter::new(file);
        let mut n = 0u64;
        for v in lines {
            serde_json::to_writer(&mut w, &v).map_err(|e| e.to_string())?;
            w.write_all(b"\n").map_err(|e| e.to_string())?;
            n += 1;
        }
        w.flush().map_err(|e| e.to_string())?;
        drop(w);
        if n == 0 {
            let _ = fs::remove_file(&path);
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|e| e.to_string())?;
        let origin = Origin { path: format!("_loginsight/{name}"), note: Some(format!("{n} eventos gerados pelo LogInsight")), ..Default::default() };
        let sha = hex(&Sha256::digest(&bytes));
        self.record(&path, bytes.len() as u64, sha, &origin)?;
        self.files -= 1;
        self.bytes -= bytes.len() as u64;
        self.analysis.push(path.clone());
        Ok(Some((path, n)))
    }

    pub fn finish(&mut self) -> Result<(), String> {
        self.custody.flush().map_err(|e| e.to_string())
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn set_mtime(file: &File, iso: Option<&str>) {
    let Some(t) = iso.and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) else { return };
    let Ok(st) = std::time::SystemTime::UNIX_EPOCH.checked_add(std::time::Duration::from_millis(t.timestamp_millis().max(0) as u64)).ok_or(()) else { return };
    let _ = file.set_times(std::fs::FileTimes::new().set_modified(st));
}
