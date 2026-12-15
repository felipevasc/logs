//! Checks against real images (scripts/forensics/make-test-images.sh). Ignored by
//! default; run with LOGINSIGHT_FORENSIC_IMAGE=<image> LOGINSIGHT_FORENSIC_OUT=<tsv>.

use super::{container, fs, volume};
use sha2::{Digest, Sha256};
use std::io::Write;

fn sha256(src: &dyn super::io::Source) -> String {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut off = 0;
    while off < src.len() {
        let n = src.read_at(off, &mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
    super::util::hex(&h.finalize())
}

#[test]
#[ignore]
fn dump_image_listing() {
    let path = std::env::var("LOGINSIGHT_FORENSIC_IMAGE").expect("LOGINSIGHT_FORENSIC_IMAGE");
    let out = std::env::var("LOGINSIGHT_FORENSIC_OUT").expect("LOGINSIGHT_FORENSIC_OUT");
    let opened = container::open(std::path::Path::new(&path)).unwrap();
    eprintln!("{:?}", opened.info);
    let mut w = std::io::BufWriter::new(std::fs::File::create(out).unwrap());
    for m in volume::scan(&opened.source) {
        eprintln!("{:?}", m.volume);
        if !m.volume.readable {
            continue;
        }
        let f = fs::open(&m.volume.filesystem, m.source.clone()).unwrap();
        eprintln!("{:?}", f.info());
        let start = m.volume.start / 512;
        let mut rows = Vec::new();
        f.walk(&mut |e, p| {
            rows.push((e.clone(), p.to_string()));
            true
        })
        .unwrap();
        for (e, p) in rows {
            let hash = if !e.dir && e.readable && e.size <= 64 << 20 { f.open(e.id, "").map(|s| sha256(s.as_ref())).unwrap_or_else(|err| format!("ERRO {err}")) } else { "-".into() };
            writeln!(w, "{start}\t{}\t{}\t{hash}\t{}\t{:?}", e.deleted as u8, p.replace('\\', "/"), e.origin, e.recovery).unwrap();
        }
    }
}

#[test]
#[ignore]
fn container_streams_match_raw() {
    let images = std::env::var("LOGINSIGHT_FORENSIC_IMAGES").expect("LOGINSIGHT_FORENSIC_IMAGES");
    let size: u64 = std::env::var("LOGINSIGHT_FORENSIC_SIZE").expect("LOGINSIGHT_FORENSIC_SIZE").parse().unwrap();
    let mut hashes = Vec::new();
    for path in images.split(';') {
        let opened = container::open(std::path::Path::new(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        let src = super::io::Slice::new(opened.source.clone(), 0, size);
        let h = sha256(&src);
        eprintln!("{path}\t{}\t{}\t{:?}\t{}", opened.info.format, opened.info.media_size, opened.info.warnings, h);
        hashes.push(h);
    }
    assert!(hashes.windows(2).all(|w| w[0] == w[1]), "conteúdos diferentes");
}

/// Triage + carving of an image into LOGINSIGHT_FORENSIC_OUT_DIR; prints the summary.
#[test]
#[ignore]
fn triage_image() {
    let path = std::env::var("LOGINSIGHT_FORENSIC_IMAGE").expect("LOGINSIGHT_FORENSIC_IMAGE");
    let out_dir = std::path::PathBuf::from(std::env::var("LOGINSIGHT_FORENSIC_OUT_DIR").expect("LOGINSIGHT_FORENSIC_OUT_DIR"));
    let name = std::path::Path::new(&path).file_name().unwrap().to_string_lossy().into_owned();
    let _ = std::fs::remove_dir_all(super::output::root_for(&out_dir, &name));
    let opened = container::open(std::path::Path::new(&path)).unwrap();
    let mapped = volume::scan(&opened.source);
    let mut vols = Vec::new();
    for m in mapped.iter().filter(|m| m.volume.readable) {
        let f = fs::open(&m.volume.filesystem, m.source.clone()).unwrap();
        vols.push(super::triage::Vol { index: m.volume.index, label: format!("Volume {}", m.volume.index + 1), fs: f });
    }
    let mut out = super::output::Out::open(&out_dir, &name, serde_json::json!({"source.path": path})).unwrap();
    let opts: super::triage::TriageOptions = serde_json::from_value(serde_json::json!({"timeline": "full"})).unwrap();
    let r = super::triage::run(&vols, &name, &mut out, &opts).unwrap();
    eprintln!("{}", serde_json::to_string_pretty(&r).unwrap());
    for v in &vols {
        let free = v.fs.free_ranges().unwrap();
        let m = mapped.iter().find(|m| m.volume.index == v.index).unwrap();
        let c = super::session::carve_into(m.source.as_ref(), &free, super::carve::Kinds::all(), "recuperados", "teste", &mut out, &v.label).unwrap();
        eprintln!("carve {}: {}", v.label, serde_json::to_string(&serde_json::json!({"found": c.found_len(), "saved": c.saved_count()})).unwrap());
    }
}

/// Conclusions over the artifacts image (scripts/forensics/make-test-artifacts.sh):
/// stories, cited paths, anti-forensic signals and the incident window.
#[test]
#[ignore]
fn insights_on_artifacts_image() {
    let path = std::env::var("LOGINSIGHT_FORENSIC_IMAGE").expect("LOGINSIGHT_FORENSIC_IMAGE");
    let out_dir = tempfile::tempdir().unwrap();
    let name = std::path::Path::new(&path).file_name().unwrap().to_string_lossy().into_owned();
    let opened = container::open(std::path::Path::new(&path)).unwrap();
    let mapped = volume::scan(&opened.source);
    let vols: Vec<_> = mapped.iter().filter(|m| m.volume.readable).map(|m| super::triage::Vol { index: m.volume.index, label: format!("Volume {}", m.volume.index + 1), fs: fs::open(&m.volume.filesystem, m.source.clone()).unwrap() }).collect();
    let mut out = super::output::Out::open(out_dir.path(), &name, serde_json::json!({"source.path": path})).unwrap();
    let r = super::triage::run(&vols, &name, &mut out, &super::triage::TriageOptions::default()).unwrap();
    let i = serde_json::to_value(&r.insights).unwrap();
    let story = |title: &str| i["stories"].as_array().unwrap().iter().find(|s| s["title"] == title).cloned().unwrap_or_else(|| panic!("sem história para {title}"));
    let has = |v: &serde_json::Value, x: &str| v.as_array().unwrap().iter().any(|e| e.as_str().map(|s| s.contains(x)).unwrap_or(false));

    let mimi = story("mimi.exe");
    assert_eq!(mimi["attention"], "alta");
    assert!(mimi["sources"].as_u64().unwrap() >= 4, "{mimi}");
    assert!(has(&mimi["roles"], "arrival") && has(&mimi["roles"], "execution"));
    assert_eq!((mimi["disk"]["state"].as_str(), mimi["disk"]["readable"].as_bool()), (Some("deleted"), Some(true)));
    assert!(has(&mimi["reasons"], "apagado do disco depois de usado"));

    let svc = story("svc.exe");
    assert_eq!(svc["disk"]["state"], "present");
    assert!(has(&svc["reasons"], "datas do arquivo possivelmente alteradas"), "{svc}");
    assert!(has(&svc["reasons"], "exclusão do Defender"));
    assert!(has(&svc["roles"], "persistence") && has(&svc["roles"], "defense"));

    assert_eq!(story("x.dll")["disk"]["state"], "deleted");
    assert_eq!(story("u.exe")["disk"]["state"], "missing");
    assert!(has(&story("198.51.100.7")["roles"], "arrival"));

    let signal = |kind: &str| i["signals"].as_array().unwrap().iter().find(|s| s["kind"] == kind).cloned().unwrap_or_else(|| panic!("sem sinal {kind}"));
    assert!(signal("log-gap")["items"][0].as_str().unwrap().contains("37 faltando"));
    assert_eq!(signal("evtx-deleted")["actions"][0]["kind"], "recover");
    assert_eq!(signal("evtx-missing")["actions"][0]["kind"], "carve-logs");
    assert!(signal("deletion-burst")["items"][0].as_str().unwrap().contains("lote (64)"));
    assert!(has(&signal("timestomp")["items"], "svc.exe"));

    let w = &i["window"];
    assert!(w["start"].as_str().unwrap().starts_with("2025-11-30T20:00"), "{w}");
    assert!(w["end"].as_str().unwrap().starts_with("2025-11-30T22:05"), "{w}");
    let rows = i["paths"]["rows"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["disk"]["state"] == "recycled" && r["disk"]["cited"].as_str().unwrap().ends_with("planilha-salarios.xlsx")));
    assert!(r.outputs.iter().any(|(p, n)| p.ends_with("conclusoes.jsonl") && *n > 5));
}
