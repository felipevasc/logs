//! Read-only file systems over a volume, including what was deleted.

pub mod ad1;
pub mod ext;
pub mod fat;
pub mod lznt1;
pub mod ntfs;

use super::io::{Shared, Source};
use serde::Serialize;
use std::io;
use std::sync::Arc;

/// Recovery estimate of a deleted entry's content.
pub mod recovery {
    /// Every cluster of the content is free: likely intact (unless reused and freed again).
    pub const INTACT: &str = "intact";
    /// Some clusters are now allocated to other files.
    pub const PARTIAL: &str = "partial";
    /// Every cluster is in use by something else.
    pub const OVERWRITTEN: &str = "overwritten";
    /// Content stored inside the metadata record itself.
    pub const RESIDENT: &str = "resident";
    /// Empty file.
    pub const EMPTY: &str = "empty";
    /// Only the name and dates survived (content pointers were cleared).
    pub const NAME_ONLY: &str = "name-only";
    /// Contiguity assumed (FAT chains are cleared on deletion).
    pub const ASSUMED: &str = "assumed";
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Stream {
    pub name: String,
    pub size: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub id: u64,
    pub parent: u64,
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub deleted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<&'static str>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub changed: Option<String>,
    pub origin: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<u64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<Stream>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<(String, String)>,
    /// Can the content be read (deleted or not)?
    pub readable: bool,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct FsInfo {
    pub kind: String,
    pub label: String,
    pub cluster_size: u64,
    pub total_bytes: u64,
    pub free_bytes: Option<u64>,
    pub details: Vec<(String, String)>,
    pub entries: u64,
    pub deleted: u64,
    pub separator: char,
}

pub trait FileSystem: Send + Sync {
    fn info(&self) -> FsInfo;
    fn root(&self) -> u64;
    fn list(&self, dir: u64) -> Result<Vec<Entry>, String>;
    fn stat(&self, id: u64) -> Result<Entry, String>;
    /// Content of a file (`stream` = "" for the main data, or an alternate stream name).
    fn open(&self, id: u64, stream: &str) -> Result<Shared, String>;
    /// Every entry, live and deleted, with its path; return `false` to stop.
    fn walk(&self, visit: &mut dyn FnMut(&Entry, &str) -> bool) -> Result<(), String>;
    fn path(&self, id: u64) -> String;
    /// Free byte ranges of the volume (where deleted data may survive).
    fn free_ranges(&self) -> Result<Vec<(u64, u64)>, String>;
}

pub fn open(kind: &str, volume: Shared) -> Result<Arc<dyn FileSystem>, String> {
    match kind {
        "NTFS" => Ok(Arc::new(ntfs::Ntfs::open(volume)?)),
        "FAT12" | "FAT16" | "FAT32" => Ok(Arc::new(fat::Fat::open(volume)?)),
        "exFAT" => Ok(Arc::new(fat::ExFat::open(volume)?)),
        "ext2" | "ext3" | "ext4" => Ok(Arc::new(ext::Ext::open(volume)?)),
        "AD1" => Ok(Arc::new(ad1::Ad1::open(volume)?)),
        other => Err(format!("{other} ainda não é navegado.")),
    }
}

/// A run of clusters: `lcn = None` for sparse (reads as zeros).
#[derive(Clone, Copy, Debug)]
pub struct Run {
    pub vcn: u64,
    pub len: u64,
    pub lcn: Option<u64>,
}

/// Content laid out in cluster runs over a volume.
pub struct RunSource {
    pub volume: Shared,
    pub runs: Vec<Run>,
    pub cluster: u64,
    pub size: u64,
    /// Bytes past the initialized size read as zeros (NTFS valid data length).
    pub initialized: u64,
}

impl Source for RunSource {
    fn len(&self) -> u64 {
        self.size
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let want = buf.len().min((self.size - offset) as usize);
        let mut done = 0;
        while done < want {
            let pos = offset + done as u64;
            let vcn = pos / self.cluster;
            let idx = self.runs.partition_point(|r| r.vcn + r.len <= vcn);
            let Some(run) = self.runs.get(idx).filter(|r| r.vcn <= vcn) else {
                buf[done..want].fill(0);
                done = want;
                break;
            };
            let run_end = (run.vcn + run.len) * self.cluster;
            let n = ((run_end - pos) as usize).min(want - done);
            if pos >= self.initialized {
                buf[done..done + n].fill(0);
            } else {
                let n_init = n.min((self.initialized - pos) as usize);
                match run.lcn {
                    None => buf[done..done + n_init].fill(0),
                    Some(lcn) => {
                        let at = lcn * self.cluster + (pos - run.vcn * self.cluster);
                        super::io::read_exact_at(self.volume.as_ref(), at, &mut buf[done..done + n_init]).or_else(|e| {
                            if e.kind() == io::ErrorKind::UnexpectedEof {
                                buf[done..done + n_init].fill(0);
                                Ok(())
                            } else {
                                Err(e)
                            }
                        })?;
                    }
                }
                buf[done + n_init..done + n].fill(0);
            }
            done += n;
        }
        Ok(done)
    }
}

/// Fraction of the run clusters that a bitmap marks as allocated: (allocated, total).
pub fn allocated_share(runs: &[Run], bitmap: &[u8]) -> (u64, u64) {
    let (mut used, mut total) = (0u64, 0u64);
    for r in runs {
        let Some(lcn) = r.lcn else { continue };
        for c in lcn..lcn + r.len.min(1 << 24) {
            total += 1;
            let byte = (c / 8) as usize;
            if bitmap.get(byte).map(|b| b & (1 << (c % 8)) != 0).unwrap_or(true) {
                used += 1;
            }
        }
    }
    (used, total)
}

pub fn recovery_from_share(used: u64, total: u64) -> &'static str {
    if total == 0 {
        recovery::EMPTY
    } else if used == 0 {
        recovery::INTACT
    } else if used == total {
        recovery::OVERWRITTEN
    } else {
        recovery::PARTIAL
    }
}

/// Free cluster ranges of an allocation bitmap, as byte ranges.
pub fn free_from_bitmap(bitmap: &[u8], clusters: u64, cluster: u64, first_byte: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut start: Option<u64> = None;
    for c in 0..clusters {
        let used = bitmap.get((c / 8) as usize).map(|b| b & (1 << (c % 8)) != 0).unwrap_or(true);
        match (used, start) {
            (false, None) => start = Some(c),
            (true, Some(s)) => {
                out.push((first_byte + s * cluster, (c - s) * cluster));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        out.push((first_byte + s * cluster, (clusters - s) * cluster));
    }
    out
}
