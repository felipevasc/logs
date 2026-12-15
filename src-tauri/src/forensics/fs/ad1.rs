//! The tree of an AD1 logical image (see `container::ad1`) as a read-only file
//! system. Each item has a fixed header (next sibling, first child, metadata
//! list, block table, size, type, name) and a list of metadata (dates in UTC,
//! attributes, MD5/SHA-1 computed by FTK at acquisition). File content is
//! stored in zlib blocks of the image's block size, read on demand.

use super::{Entry, FileSystem, FsInfo};
use crate::forensics::io::{eof, read_some, read_vec, Lru, Shared, Source};
use crate::forensics::util::{u32le, u64le};
use parking_lot::Mutex;
use std::collections::HashSet;
use std::io::{self, Read};
use std::sync::{Arc, OnceLock};

const MAX_ITEMS: usize = 20_000_000;
const ROOT: u64 = 0;

/// Item names and texts: UTF-8 when valid, otherwise Windows-1252 (FTK writes both).
pub fn text(b: &[u8]) -> String {
    let b = b.split(|&c| c == 0).next().unwrap_or(b);
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode_without_bom_handling(b).0.into_owned(),
    }
}

/// `20261210T001614.654105` (UTC) → `2026-12-10T00:16:14.654105Z`.
fn when(v: &str) -> Option<String> {
    let v = v.trim();
    let b = v.as_bytes();
    if b.len() < 15 || b[8] != b'T' || !b[..8].iter().chain(&b[9..15]).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let frac = v.get(15..).filter(|f| f.starts_with('.') && f.len() > 1 && f[1..].bytes().all(|c| c.is_ascii_digit())).unwrap_or("");
    Some(format!("{}-{}-{}T{}:{}:{}{frac}Z", &v[..4], &v[4..6], &v[6..8], &v[9..11], &v[11..13], &v[13..15]))
}

#[derive(Default, Clone)]
struct Meta {
    accessed: Option<String>,
    created: Option<String>,
    modified: Option<String>,
    flags: Vec<String>,
    extra: Vec<(String, String)>,
}

struct Node {
    parent: u64,
    name: String,
    dir: bool,
    size: u64,
    /// Address of the block table; 0 when there is no content.
    table: u64,
    children: Vec<u64>,
    meta: Meta,
}

struct Inner {
    src: Shared,
    block: u64,
    nodes: Vec<Node>,
    source_name: String,
    warnings: Vec<String>,
    cache: Mutex<Lru<(u64, u64), Arc<Vec<u8>>>>,
}

pub struct Ad1 {
    inner: Arc<Inner>,
}

fn parse_meta(src: &dyn Source, mut at: u64, node: &mut Node) {
    let mut guard = 0;
    while at != 0 && guard < 1024 {
        guard += 1;
        let Ok(h) = read_vec(src, at, 20) else { break };
        let (next, category, key, len) = (u64le(&h, 0), u32le(&h, 8), u32le(&h, 12), u32le(&h, 16) as usize);
        let value = text(&read_some(src, at + 20, len.min(64 << 10)).unwrap_or_default());
        let truthy = value.eq_ignore_ascii_case("true");
        let m = &mut node.meta;
        match (category, key) {
            (1, 0x5001) => m.extra.push(("MD5 gravado".into(), value.to_ascii_lowercase())),
            (1, 0x5002) => m.extra.push(("SHA-1 gravado".into(), value.to_ascii_lowercase())),
            (1, k) => m.extra.push((format!("Hash gravado (0x{k:X})"), value)),
            (2, 2) if !matches!(value.as_str(), "1" | "3") => m.extra.push(("Classe do item no FTK".into(), value)),
            (2, _) => {}
            (3, 3) => {
                if value.parse::<u64>().ok().filter(|&s| s != node.size && !node.dir).is_some() {
                    m.extra.push(("Tamanho registrado".into(), value));
                }
            }
            (4, 0x0D) if truthy => m.flags.push("criptografado (EFS)".into()),
            (4, 0x0E) if truthy => m.extra.push(("Compactado no NTFS".into(), "sim".into())),
            (4, 0x1E) if !truthy && !value.is_empty() => m.extra.push(("Arquivo real".into(), "não (item derivado pelo FTK)".into())),
            (4, 0x1002) if truthy => m.flags.push("oculto".into()),
            (4, 0x1003) if truthy => m.flags.push("sistema".into()),
            (4, 0x1004) if truthy => m.extra.push(("Somente leitura".into(), "sim".into())),
            (4, _) => {}
            (5, 7) => m.accessed = when(&value),
            (5, 8) => m.created = when(&value),
            (5, 9) => m.modified = when(&value),
            (5, k) => {
                if let Some(t) = when(&value) {
                    m.extra.push((format!("Data (0x{k:X})"), t));
                }
            }
            (c, k) if !value.is_empty() && m.extra.len() < 32 => m.extra.push((format!("Metadado {c}/0x{k:X}"), value.chars().take(200).collect())),
            _ => {}
        }
        at = next;
    }
}

impl Ad1 {
    pub fn open(src: Shared) -> Result<Self, String> {
        let h = read_vec(src.as_ref(), 0, 0x5C).map_err(|_| "Cabeçalho lógico do AD1 truncado.".to_string())?;
        if !h.starts_with(crate::forensics::container::ad1::LOGICAL) {
            return Err("Não é uma imagem lógica AD1.".into());
        }
        let block = u32le(&h, 0x18) as u64;
        if !(4096..=(16 << 20)).contains(&block) {
            return Err(format!("Tamanho de bloco do AD1 inválido ({block})."));
        }
        let source_name = text(&read_some(src.as_ref(), u64le(&h, 0x34), (u32le(&h, 0x2C) as usize).min(4096)).unwrap_or_default());
        let len = src.len();
        let mut nodes = vec![Node { parent: ROOT, name: String::new(), dir: true, size: 0, table: 0, children: Vec::new(), meta: Meta::default() }];
        let mut warnings = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        let mut stack: Vec<(u64, u64)> = vec![(u64le(&h, 0x24), ROOT)];
        'chains: while let Some((first, parent)) = stack.pop() {
            let mut at = first;
            while at != 0 {
                crate::operations::check()?;
                if nodes.len() >= MAX_ITEMS {
                    warnings.push(format!("A imagem tem mais de {MAX_ITEMS} itens; o restante não foi listado."));
                    break 'chains;
                }
                if !seen.insert(at) {
                    warnings.push("A árvore de itens tem uma referência circular; a parte repetida foi ignorada.".into());
                    break;
                }
                let Ok(item) = read_vec(src.as_ref(), at, 48) else {
                    warnings.push(format!("Item em 0x{at:X} está fora da imagem (segmento faltando ou truncado)."));
                    break;
                };
                let (next, child, meta, table, size, kind, name_len) = (u64le(&item, 0), u64le(&item, 8), u64le(&item, 16), u64le(&item, 24), u64le(&item, 32), u32le(&item, 40), u32le(&item, 44) as usize);
                let mut name = text(&read_some(src.as_ref(), at + 48, name_len.min(32 << 10)).unwrap_or_default());
                if name.is_empty() {
                    name = format!("(sem nome 0x{at:X})");
                }
                let dir = kind == 5;
                let id = nodes.len() as u64;
                let mut node = Node { parent, name, dir, size: if dir { 0 } else { size }, table: if dir || table >= len { 0 } else { table }, children: Vec::new(), meta: Meta::default() };
                if meta != 0 && meta < len {
                    parse_meta(src.as_ref(), meta, &mut node);
                }
                nodes.push(node);
                nodes[parent as usize].children.push(id);
                if child != 0 && child < len {
                    stack.push((child, id));
                }
                if nodes.len() % 20_000 == 0 {
                    crate::operations::report_progress("imagem", "fs-open", "Lendo a árvore do AD1", nodes.len(), nodes.len() + 1, "itens", 0);
                }
                at = if next < len { next } else { 0 };
            }
        }
        // Items keep the order FTK stored them in.
        Ok(Self { inner: Arc::new(Inner { src, block, nodes, source_name, warnings, cache: Mutex::new(Lru::new(512)) }) })
    }

    fn node(&self, id: u64) -> Result<&Node, String> {
        self.inner.nodes.get(id as usize).ok_or_else(|| "Item inexistente na imagem AD1.".to_string())
    }

    fn entry(&self, id: u64) -> Entry {
        let n = &self.inner.nodes[id as usize];
        Entry {
            id,
            parent: n.parent,
            name: n.name.clone(),
            dir: n.dir,
            size: n.size,
            deleted: false,
            recovery: None,
            created: n.meta.created.clone(),
            modified: n.meta.modified.clone(),
            accessed: n.meta.accessed.clone(),
            changed: None,
            origin: "AD1",
            record: None,
            flags: n.meta.flags.clone(),
            streams: Vec::new(),
            extra: n.meta.extra.clone(),
            readable: !n.dir && (n.table != 0 || n.size == 0),
        }
    }
}

/// A file's content: blocks found through its table, decompressed on demand.
struct Content {
    inner: Arc<Inner>,
    table: u64,
    size: u64,
    blocks: OnceLock<Result<Vec<u64>, String>>,
}

impl Content {
    fn addresses(&self) -> io::Result<&Vec<u64>> {
        let r = self.blocks.get_or_init(|| {
            let src = self.inner.src.as_ref();
            let count = read_vec(src, self.table, 8).map(|b| u64le(&b, 0)).map_err(|e| e.to_string())?;
            let expected = self.size.div_ceil(self.inner.block);
            if count < expected || count > expected + 2 || count > 1 << 28 {
                return Err(format!("Tabela de blocos inconsistente ({count} blocos para {} bytes).", self.size));
            }
            let raw = read_vec(src, self.table + 8, (count as usize + 1) * 8).map_err(|e| e.to_string())?;
            Ok((0..=count as usize).map(|i| u64le(&raw, i * 8)).collect())
        });
        r.as_ref().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.clone()))
    }

    fn block(&self, index: u64) -> io::Result<Arc<Vec<u8>>> {
        let key = (self.table, index);
        if let Some(b) = self.inner.cache.lock().get(&key) {
            return Ok(b);
        }
        let addresses = self.addresses()?;
        let (Some(&a), Some(&b)) = (addresses.get(index as usize), addresses.get(index as usize + 1)) else { return Err(eof()) };
        let block = self.inner.block;
        let want = (self.size - index * block).min(block) as usize;
        if b <= a || b - a > block * 2 + 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Bloco {index} com endereço inválido no AD1.")));
        }
        let packed = read_vec(self.inner.src.as_ref(), a, (b - a) as usize)?;
        let mut data = Vec::with_capacity(want);
        flate2::read::ZlibDecoder::new(&packed[..]).take(block).read_to_end(&mut data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("Bloco {index} corrompido no AD1: {e}")))?;
        if data.len() < want {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("Bloco {index} do AD1 mais curto que o esperado.")));
        }
        data.truncate(want);
        let data = Arc::new(data);
        self.inner.cache.lock().put(key, data.clone());
        Ok(data)
    }
}

impl Source for Content {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((self.size - offset) as usize);
        let mut done = 0;
        while done < want {
            let at = offset + done as u64;
            let (index, inner) = (at / self.inner.block, (at % self.inner.block) as usize);
            let b = self.block(index)?;
            let n = (b.len() - inner).min(want - done);
            if n == 0 {
                break;
            }
            buf[done..done + n].copy_from_slice(&b[inner..inner + n]);
            done += n;
        }
        Ok(done)
    }
}

impl FileSystem for Ad1 {
    fn info(&self) -> FsInfo {
        let i = &self.inner;
        let files = i.nodes.iter().skip(1).filter(|n| !n.dir).count();
        let hashed = i.nodes.iter().filter(|n| n.meta.extra.iter().any(|(k, _)| k == "MD5 gravado" || k == "SHA-1 gravado")).count();
        let mut details = vec![("Arquivos".into(), files.to_string()), ("Pastas".into(), (i.nodes.len() - 1 - files).to_string()), ("Com MD5/SHA-1 da aquisição".into(), hashed.to_string()), ("Bloco compactado".into(), format!("{} KiB", i.block / 1024))];
        if !i.source_name.is_empty() {
            details.insert(0, ("Origem dos dados".into(), i.source_name.clone()));
        }
        details.extend(i.warnings.iter().map(|w| ("Aviso".to_string(), w.clone())));
        FsInfo {
            kind: "AD1".into(),
            label: i.source_name.clone(),
            cluster_size: i.block,
            total_bytes: i.nodes.iter().map(|n| n.size).sum(),
            free_bytes: None,
            details,
            entries: (i.nodes.len() - 1) as u64,
            deleted: 0,
            separator: '\\',
        }
    }
    fn root(&self) -> u64 {
        ROOT
    }
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String> {
        let n = self.node(dir)?;
        if !n.dir {
            return Err("Não é uma pasta.".into());
        }
        Ok(n.children.iter().map(|&c| self.entry(c)).collect())
    }
    fn stat(&self, id: u64) -> Result<Entry, String> {
        self.node(id)?;
        Ok(self.entry(id))
    }
    fn open(&self, id: u64, stream: &str) -> Result<Shared, String> {
        let n = self.node(id)?;
        if !stream.is_empty() {
            return Err("Imagens AD1 não guardam fluxos alternativos.".into());
        }
        if n.dir {
            return Err("Pastas não têm conteúdo.".into());
        }
        if n.size == 0 {
            return Ok(Arc::new(crate::forensics::io::Bytes(Vec::new())));
        }
        if n.table == 0 {
            return Err("O conteúdo deste item não foi gravado na imagem.".into());
        }
        Ok(Arc::new(Content { inner: self.inner.clone(), table: n.table, size: n.size, blocks: OnceLock::new() }))
    }
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String> {
        let mut stack: Vec<(u64, String)> = self.inner.nodes[0].children.iter().rev().map(|&c| (c, String::new())).collect();
        while let Some((id, prefix)) = stack.pop() {
            let n = &self.inner.nodes[id as usize];
            let path = if prefix.is_empty() { n.name.clone() } else { format!("{prefix}\\{}", n.name) };
            if !visit(&self.entry(id), &path) {
                return Ok(());
            }
            for &c in n.children.iter().rev() {
                stack.push((c, path.clone()));
            }
        }
        Ok(())
    }
    fn path(&self, id: u64) -> String {
        let mut parts = Vec::new();
        let mut at = id;
        let mut guard = 0;
        while at != ROOT && guard < 4096 {
            let Some(n) = self.inner.nodes.get(at as usize) else { break };
            parts.push(n.name.as_str());
            at = n.parent;
            guard += 1;
        }
        parts.reverse();
        parts.join("\\")
    }
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String> {
        Ok(Vec::new())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::forensics::io::Bytes;
    use std::io::Write;

    /// A file or folder for [`build`]: path with `/`, content (None = folder).
    pub type Item<'a> = (&'a str, Option<&'a [u8]>);

    /// Writes AD1 segments like FTK Imager 8 does: returns each segment's bytes.
    /// `fragments` × 64 KiB of data per segment (0 = one segment).
    pub fn build(items: &[Item], fragments: u32, block: u32) -> Vec<Vec<u8>> {
        struct T {
            name: String,
            content: Option<Vec<u8>>,
            children: Vec<usize>,
        }
        let mut tree = vec![T { name: String::new(), content: None, children: Vec::new() }];
        for (path, content) in items {
            let mut at = 0;
            let parts: Vec<&str> = path.split('/').collect();
            for (i, p) in parts.iter().enumerate() {
                let last = i + 1 == parts.len();
                let found = tree[at].children.iter().copied().find(|&c| tree[c].name == *p);
                at = match found {
                    Some(c) => c,
                    None => {
                        tree.push(T { name: p.to_string(), content: if last { content.map(|c| c.to_vec()) } else { None }, children: Vec::new() });
                        let id = tree.len() - 1;
                        tree[at].children.push(id);
                        id
                    }
                };
            }
        }
        let mut img = vec![0u8; 0x5C];
        img[..14].copy_from_slice(LOGICAL_SIG);
        img[0x10..0x14].copy_from_slice(&4u32.to_le_bytes());
        img[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        img[0x18..0x1C].copy_from_slice(&block.to_le_bytes());
        let source = b"E:\\Teste";
        img[0x2C..0x30].copy_from_slice(&(source.len() as u32).to_le_bytes());
        img[0x30..0x32].copy_from_slice(b"AD");
        img[0x34..0x3C].copy_from_slice(&0x5Cu64.to_le_bytes());
        img.extend_from_slice(source);
        let put = |img: &mut Vec<u8>, at: usize, v: u64| img[at..at + 8].copy_from_slice(&v.to_le_bytes());
        // Items are written depth-first; links are patched once the targets exist.
        fn write(tree: &[T], id: usize, img: &mut Vec<u8>, block: u32, put: &dyn Fn(&mut Vec<u8>, usize, u64)) -> usize {
            let t = &tree[id];
            let at = img.len();
            let dir = t.content.is_none();
            let size = t.content.as_ref().map(|c| c.len()).unwrap_or(0) as u64;
            img.extend_from_slice(&[0u8; 48]);
            put(img, at + 32, size);
            img[at + 40..at + 44].copy_from_slice(&(if dir { 5u32 } else { 0 }).to_le_bytes());
            img[at + 44..at + 48].copy_from_slice(&(t.name.len() as u32).to_le_bytes());
            img.extend_from_slice(t.name.as_bytes());
            img.extend_from_slice(&[0u8; 8]);
            // Metadata: class, size, dates, attributes, hashes.
            let mut meta: Vec<(u32, u32, String)> = vec![(2, 2, if dir { "3" } else { "1" }.into()), (3, 3, size.to_string()), (5, 7, "20261210T000702.233892".into()), (5, 8, "20261210T000032.838315".into()), (5, 9, "20261129T213724".into()), (4, 0x1002, "false".into())];
            if let Some(c) = &t.content {
                meta.push((1, 0x5001, { let mut h = crate::forensics::hash::Md5::default(); h.update(c); h.hex() }));
                meta.push((1, 0x5002, { let mut h = crate::forensics::hash::Sha1::default(); h.update(c); h.hex() }));
            }
            put(img, at + 16, img.len() as u64);
            for (i, (c, k, v)) in meta.iter().enumerate() {
                let m = img.len();
                img.extend_from_slice(&[0u8; 20]);
                img[m + 8..m + 12].copy_from_slice(&c.to_le_bytes());
                img[m + 12..m + 16].copy_from_slice(&k.to_le_bytes());
                img[m + 16..m + 20].copy_from_slice(&(v.len() as u32).to_le_bytes());
                img.extend_from_slice(v.as_bytes());
                if i + 1 < meta.len() {
                    let next = img.len() as u64;
                    put(img, m, next);
                }
            }
            if let Some(c) = &t.content {
                if !c.is_empty() {
                    let blocks: Vec<Vec<u8>> = c.chunks(block as usize).map(|b| {
                        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                        z.write_all(b).unwrap();
                        z.finish().unwrap()
                    }).collect();
                    put(img, at + 24, img.len() as u64);
                    img.extend_from_slice(&(blocks.len() as u64).to_le_bytes());
                    let table = img.len();
                    img.extend(std::iter::repeat_n(0u8, (blocks.len() + 1) * 8));
                    for (i, b) in blocks.iter().enumerate() {
                        let a = img.len() as u64;
                        put(img, table + i * 8, a);
                        img.extend_from_slice(b);
                    }
                    let end = img.len() as u64;
                    put(img, table + blocks.len() * 8, end);
                }
            }
            let mut previous: Option<usize> = None;
            for &c in &t.children {
                let child = write(tree, c, img, block, put);
                match previous {
                    None => put(img, at + 8, child as u64),
                    Some(p) => put(img, p, child as u64),
                }
                previous = Some(child);
            }
            at
        }
        let mut previous: Option<usize> = None;
        for &c in &tree[0].children {
            let at = write(&tree, c, &mut img, block, &put);
            match previous {
                None => put(&mut img, 0x24, at as u64),
                Some(p) => put(&mut img, p, at as u64),
            }
            previous = Some(at);
        }
        let span = if fragments == 0 { img.len().max(1) } else { fragments as usize * 65536 };
        let parts: Vec<&[u8]> = img.chunks(span).collect();
        parts.iter().enumerate().map(|(i, data)| {
            let mut seg = vec![0u8; 512];
            seg[..15].copy_from_slice(b"ADSEGMENTEDFILE");
            seg[0x10..0x14].copy_from_slice(&1u32.to_le_bytes());
            seg[0x14..0x18].copy_from_slice(&2u32.to_le_bytes());
            seg[0x18..0x1C].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            seg[0x1C..0x20].copy_from_slice(&(parts.len() as u32).to_le_bytes());
            seg[0x22..0x26].copy_from_slice(&(if fragments == 0 { 128_000 } else { fragments }).to_le_bytes());
            seg[0x28..0x2C].copy_from_slice(&512u32.to_le_bytes());
            seg.extend_from_slice(data);
            seg
        }).collect()
    }
    const LOGICAL_SIG: &[u8; 14] = b"ADLOGICALIMAGE";

    #[test]
    fn dates_and_names() {
        assert_eq!(when("20261210T001614.654105").as_deref(), Some("2026-12-10T00:16:14.654105Z"));
        assert_eq!(when("20261129T213725").as_deref(), Some("2026-11-29T21:37:25Z"));
        assert_eq!(when("garbage"), None);
        assert_eq!(text(b"An\xe1lise"), "Análise");
        assert_eq!(text("Análise".as_bytes()), "Análise");
    }

    #[test]
    fn tree_and_content_round_trip() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let segs = build(&[("logs/Security.evtx", Some(b"ElfFile\0rest")), ("logs/sub/empty.txt", Some(b"")), ("big.bin", Some(&big)), ("vazia", None)], 0, 65536);
        let data: Vec<u8> = segs[0][512..].to_vec();
        let fs = Ad1::open(Arc::new(Bytes(data))).unwrap();
        let root = fs.list(fs.root()).unwrap();
        assert_eq!(root.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["logs", "big.bin", "vazia"]);
        let logs = &root[0];
        assert!(logs.dir);
        let inside = fs.list(logs.id).unwrap();
        let evtx = inside.iter().find(|e| e.name == "Security.evtx").unwrap();
        assert_eq!(evtx.created.as_deref(), Some("2026-12-10T00:00:32.838315Z"));
        assert_eq!(evtx.modified.as_deref(), Some("2026-11-29T21:37:24Z"));
        assert!(evtx.extra.iter().any(|(k, v)| k == "MD5 gravado" && v.len() == 32));
        let src = fs.open(evtx.id, "").unwrap();
        assert_eq!(read_some(src.as_ref(), 0, 64).unwrap(), b"ElfFile\0rest");
        let b = fs.open(root[1].id, "").unwrap();
        assert_eq!(b.len(), big.len() as u64);
        assert_eq!(read_some(b.as_ref(), 65530, 20).unwrap(), &big[65530..65550]);
        assert_eq!(read_some(b.as_ref(), 0, big.len()).unwrap(), big);
        assert_eq!(fs.path(evtx.id), "logs\\Security.evtx");
        let mut paths = Vec::new();
        fs.walk(&mut |_, p| { paths.push(p.to_string()); true }).unwrap();
        assert_eq!(paths, ["logs", "logs\\Security.evtx", "logs\\sub", "logs\\sub\\empty.txt", "big.bin", "vazia"]);
        assert_eq!(fs.info().entries, 6);
    }
}
