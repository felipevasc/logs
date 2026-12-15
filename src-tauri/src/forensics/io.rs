//! Positional, thread-safe reads over evidence files and the views built on them
//! (segments, partitions, decompressed containers). Nothing here ever writes.

use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::hash::Hash;
use std::io;
use std::path::Path;
use std::sync::Arc;

pub trait Source: Send + Sync {
    fn len(&self) -> u64;
    /// Reads up to `buf.len()` bytes at `offset`; returns fewer only at the end.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
}

pub type Shared = Arc<dyn Source>;

pub fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "leitura além do fim da imagem")
}

pub fn read_exact_at(src: &dyn Source, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let n = src.read_at(offset + done as u64, &mut buf[done..])?;
        if n == 0 {
            return Err(eof());
        }
        done += n;
    }
    Ok(())
}

pub fn read_vec(src: &dyn Source, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; len];
    read_exact_at(src, offset, &mut v)?;
    Ok(v)
}

/// What exists of `len` bytes at `offset` (shorter near the end, never an error for EOF).
pub fn read_some(src: &dyn Source, offset: u64, len: usize) -> io::Result<Vec<u8>> {
    if offset >= src.len() {
        return Ok(Vec::new());
    }
    let len = len.min((src.len() - offset) as usize);
    read_vec(src, offset, len)
}

fn pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
    }
}

/// A file read with positional reads (no shared cursor, safe across threads).
pub struct FileSource {
    file: File,
    len: u64,
}

impl FileSource {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(Self { file, len })
    }
}

impl Source for FileSource {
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
            let n = pread(&self.file, &mut buf[done..want], offset + done as u64)?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

impl<T: Source + ?Sized> Source for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }
}

/// Where evidence files are opened from: the computer's disks or, while
/// [`with_files`] runs, the inside of other evidence (a disk image or a memory
/// copy found in an AD1 or in a volume, with its segments and parent disks).
pub trait Files: Send + Sync {
    fn open(&self, path: &Path) -> io::Result<Shared>;
    fn is_file(&self, path: &Path) -> bool;
}

thread_local! {
    static FILES: std::cell::RefCell<Option<Arc<dyn Files>>> = const { std::cell::RefCell::new(None) };
}

/// Runs `f` with evidence files (and their sibling segments) opened from `files`, on this thread.
pub fn with_files<T>(files: Arc<dyn Files>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<dyn Files>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            FILES.with(|c| *c.borrow_mut() = previous);
        }
    }
    let _restore = Restore(FILES.with(|c| c.borrow_mut().replace(files)));
    f()
}

/// Opens an evidence file for reading (see [`with_files`]).
pub fn open_file(path: &Path) -> io::Result<Shared> {
    match FILES.with(|c| c.borrow().clone()) {
        Some(files) => files.open(path),
        None => Ok(Arc::new(FileSource::open(path)?)),
    }
}

pub fn is_file(path: &Path) -> bool {
    match FILES.with(|c| c.borrow().clone()) {
        Some(files) => files.is_file(path),
        None => path.is_file(),
    }
}

/// A window of another source (a partition, a stream inside a container).
pub struct Slice {
    inner: Shared,
    start: u64,
    len: u64,
}

impl Slice {
    pub fn new(inner: Shared, start: u64, len: u64) -> Self {
        let len = len.min(inner.len().saturating_sub(start));
        Self { inner, start, len }
    }
}

impl Source for Slice {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let n = buf.len().min((self.len - offset) as usize);
        self.inner.read_at(self.start + offset, &mut buf[..n])
    }
}

/// Several sources read as one (split raw images `.001`, `.002`…).
pub struct Concat {
    parts: Vec<(u64, Shared)>,
    len: u64,
}

impl Concat {
    pub fn new(sources: Vec<Shared>) -> Self {
        let mut start = 0;
        let mut parts = Vec::with_capacity(sources.len());
        for s in sources {
            let l = s.len();
            parts.push((start, s));
            start += l;
        }
        Self { parts, len: start }
    }
}

impl Source for Concat {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < buf.len() {
            let pos = offset + done as u64;
            if pos >= self.len {
                break;
            }
            let idx = match self.parts.binary_search_by(|(s, _)| s.cmp(&pos)) {
                Ok(i) => i,
                Err(i) => i - 1,
            };
            let (start, part) = &self.parts[idx];
            let n = part.read_at(pos - start, &mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        Ok(done)
    }
}

/// In-memory bytes (tests, small reconstructed files).
pub struct Bytes(pub Vec<u8>);

impl Source for Bytes {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.0.len() as u64 {
            return Ok(0);
        }
        let start = offset as usize;
        let n = buf.len().min(self.0.len() - start);
        buf[..n].copy_from_slice(&self.0[start..start + n]);
        Ok(n)
    }
}

/// A source made of fixed-size blocks that each cost something to produce
/// (decompressed chunks, translated grains). Blocks are cached.
pub trait BlockDevice: Send + Sync {
    fn block_size(&self) -> usize;
    fn len(&self) -> u64;
    /// Fills `out` (exactly `block_size`, or shorter for the last block).
    fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()>;
}

pub struct Blocks<D: BlockDevice> {
    pub device: D,
    cache: Mutex<Lru<u64, Arc<Vec<u8>>>>,
}

impl<D: BlockDevice> Blocks<D> {
    pub fn new(device: D, cached_blocks: usize) -> Self {
        Self { device, cache: Mutex::new(Lru::new(cached_blocks.max(4))) }
    }
    fn block(&self, index: u64) -> io::Result<Arc<Vec<u8>>> {
        if let Some(b) = self.cache.lock().get(&index) {
            return Ok(b);
        }
        let mut out = Vec::with_capacity(self.device.block_size());
        self.device.read_block(index, &mut out)?;
        let b = Arc::new(out);
        self.cache.lock().put(index, b.clone());
        Ok(b)
    }
}

impl<D: BlockDevice> Source for Blocks<D> {
    fn len(&self) -> u64 {
        self.device.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let bs = self.device.block_size() as u64;
        let len = self.device.len();
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            if pos >= len {
                break;
            }
            let block = self.block(pos / bs)?;
            let inner = (pos % bs) as usize;
            if inner >= block.len() {
                // A short block in the middle reads as zeros (missing data stays visible as zero).
                let n = ((bs as usize - inner).min(buf.len() - done)).min((len - pos) as usize);
                buf[done..done + n].fill(0);
                done += n;
                continue;
            }
            let n = (block.len() - inner).min(buf.len() - done).min((len - pos) as usize);
            buf[done..done + n].copy_from_slice(&block[inner..inner + n]);
            done += n;
        }
        Ok(done)
    }
}

/// Least-recently-used map with a fixed capacity.
pub struct Lru<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
    cap: usize,
}

impl<K: Hash + Eq + Clone, V: Clone> Lru<K, V> {
    pub fn new(cap: usize) -> Self {
        Self { map: HashMap::with_capacity(cap), order: VecDeque::with_capacity(cap), cap: cap.max(1) }
    }
    pub fn get(&mut self, k: &K) -> Option<V> {
        let v = self.map.get(k)?.clone();
        if let Some(pos) = self.order.iter().position(|x| x == k) {
            if pos + 1 != self.order.len() {
                let key = self.order.remove(pos).unwrap();
                self.order.push_back(key);
            }
        }
        Some(v)
    }
    pub fn put(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counting(u64);
    impl BlockDevice for Counting {
        fn block_size(&self) -> usize {
            4
        }
        fn len(&self) -> u64 {
            self.0
        }
        fn read_block(&self, index: u64, out: &mut Vec<u8>) -> io::Result<()> {
            out.extend((0..4).map(|i| (index * 4 + i) as u8));
            Ok(())
        }
    }

    #[test]
    fn views_read_across_boundaries() {
        let a: Shared = Arc::new(Bytes(vec![1, 2, 3]));
        let b: Shared = Arc::new(Bytes(vec![4, 5]));
        let c = Concat::new(vec![a, b]);
        assert_eq!(read_vec(&c, 1, 4).unwrap(), vec![2, 3, 4, 5]);
        let s = Slice::new(Arc::new(c), 2, 10);
        assert_eq!(s.len(), 3);
        assert_eq!(read_some(&s, 0, 9).unwrap(), vec![3, 4, 5]);
        let blocks = Blocks::new(Counting(10), 2);
        assert_eq!(read_vec(&blocks, 3, 6).unwrap(), vec![3, 4, 5, 6, 7, 8]);
        assert_eq!(read_some(&blocks, 8, 5).unwrap(), vec![8, 9]);
    }
}
