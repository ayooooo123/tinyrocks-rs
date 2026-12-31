//! Unified RocksDB 10.x-compatible database engine: read, write, WAL, flush, BlobDB, and compaction.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::BufWriter;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::blob::{self, BlobFileReader, BlobFileWriter, BlobIndex};
use crate::coding::CompressionType;
use crate::fs_ops::{self, HookedFile, IoTarget};
use crate::keys::{InternalKey, ParsedInternalKey, ValueType};
use crate::log::LogWriter;
use crate::manifest::{BlobFileMeta, SstFileMeta, VersionState};
use crate::manifest_writer::{self, VersionEditBuilder};
use crate::range_del::{FragmentedRangeTombstones, RangeTombstone};
use crate::sst::{SstIter, SstReader};
use crate::sst_writer;
use crate::wal::{self, BatchOp, MemTable, MemValue};
use crate::{Error, Result};

const MIN_BLOB_SIZE: usize = 4096;
const DEFAULT_WRITE_BUFFER_BYTES: usize = 12 * 1024 * 1024;
const DEFAULT_BLOB_FILE_SIZE: u64 = 256 * 1024 * 1024;
const DEFAULT_TARGET_L1_SST_BYTES: usize = 8 * 1024 * 1024;
const BLOB_RECORD_HEADER_SIZE: u64 = 32;
const L0_COMPACTION_TRIGGER: usize = 8;
const WAL_BUF_BYTES: usize = 256 * 1024;
const CANCEL_CHECK_INTERVAL: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanDirection {
    Forward,
    Reverse,
}

#[derive(Debug, Default, Clone)]
pub struct WriteBatch {
    ops: Vec<BatchOp>,
}

impl WriteBatch {
    pub fn put_cf(&mut self, cf_id: u32, key: &[u8], value: &[u8]) {
        self.ops.push(BatchOp::Put {
            cf_id,
            key: key.to_vec(),
            value: value.to_vec(),
        });
    }

    pub fn delete_cf(&mut self, cf_id: u32, key: &[u8]) {
        self.ops.push(BatchOp::Delete {
            cf_id,
            key: key.to_vec(),
        });
    }

    pub fn delete_range_cf(&mut self, cf_id: u32, start: &[u8], end: &[u8]) {
        self.ops.push(BatchOp::DeleteRange {
            cf_id,
            start: start.to_vec(),
            end: end.to_vec(),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

struct OpenedSst {
    meta: SstFileMeta,
    reader: Arc<SstReader>,
}

struct CompactionPlan {
    cf_id: u32,
    epoch: u64,
    levels_snap: Vec<Vec<Arc<OpenedSst>>>,
    deleted_ssts: Vec<(u32, u64)>,
    deleted_set: HashSet<u64>,
    unselected_l1_bounds: Vec<(Vec<u8>, Vec<u8>)>,
    blob_files_snap: BTreeMap<u64, BlobFileMeta>,
    sst_rdels: FragmentedRangeTombstones,
}

struct ColumnFamilyEngine {
    id: u32,
    log_number: u64,
    memtable: MemTable,
    memtable_bytes: usize,
    levels: Vec<Vec<Arc<OpenedSst>>>,
    l1_has_overlap: bool,
    blob_files: BTreeMap<u64, BlobFileMeta>,
    sst_range_dels: FragmentedRangeTombstones,
    memtable_range_dels: FragmentedRangeTombstones,
    next_epoch: u64,
}

impl ColumnFamilyEngine {
    fn rebuild_sst_range_dels(&mut self) {
        let mut raw = Vec::new();
        for lvl in &self.levels {
            for sst in lvl {
                raw.extend(sst.reader.range_dels.iter().cloned());
            }
        }
        self.sst_range_dels = FragmentedRangeTombstones::from_tombstones(raw);
    }

    fn rebuild_memtable_range_dels(&mut self) {
        self.memtable_range_dels =
            FragmentedRangeTombstones::from_tombstones(self.memtable.range_dels.iter().cloned());
    }

    fn rebuild_all_range_dels(&mut self) {
        self.rebuild_sst_range_dels();
        self.rebuild_memtable_range_dels();
    }

    fn refresh_l1_overlap(&mut self) {
        self.l1_has_overlap = self.levels.get(1).is_some_and(|l1| level_has_overlap(l1));
    }

    #[inline]
    fn max_covering_seqno(&self, user_key: &[u8]) -> Option<u64> {
        self.sst_range_dels
            .max_covering_seqno(user_key)
            .max(self.memtable_range_dels.max_covering_seqno(user_key))
    }

    fn has_any_range_dels(&self) -> bool {
        !self.sst_range_dels.is_empty() || !self.memtable_range_dels.is_empty()
    }

    fn live_blob_file_size(&self) -> u64 {
        const BLOB_HEADER_PLUS_FOOTER: u64 = 30 + 32;
        self.blob_files
            .values()
            .filter(|b| b.garbage_blob_count < b.total_blob_count)
            .map(|b| b.total_blob_bytes + BLOB_HEADER_PLUS_FOOTER)
            .sum()
    }

    fn live_blob_file_garbage_size(&self) -> u64 {
        self.blob_files
            .values()
            .filter(|b| b.garbage_blob_count < b.total_blob_count)
            .map(|b| b.garbage_blob_bytes)
            .sum()
    }
}

fn is_range_del_sentinel(k: &InternalKey) -> bool {
    k.seqno == crate::keys::MAX_SEQUENCE_NUMBER && k.value_type == ValueType::RangeDeletion
}

fn sst_contains_user_key(meta: &SstFileMeta, key: &[u8]) -> bool {
    if key < meta.smallest.user_key.as_slice() {
        return false;
    }
    if is_range_del_sentinel(&meta.largest) {
        key < meta.largest.user_key.as_slice()
    } else {
        key <= meta.largest.user_key.as_slice()
    }
}

fn sst_bounds_overlap(a: &SstFileMeta, b: &SstFileMeta) -> bool {
    let a_before_b_end = if is_range_del_sentinel(&b.largest) {
        a.smallest.user_key < b.largest.user_key
    } else {
        a.smallest.user_key <= b.largest.user_key
    };
    let b_before_a_end = if is_range_del_sentinel(&a.largest) {
        b.smallest.user_key < a.largest.user_key
    } else {
        b.smallest.user_key <= a.largest.user_key
    };
    a_before_b_end && b_before_a_end
}

fn sst_overlaps_key_range(meta: &SstFileMeta, start: Option<&[u8]>, end: Option<&[u8]>) -> bool {
    if let Some(s) = start {
        let after_or_at_start = if is_range_del_sentinel(&meta.largest) {
            meta.largest.user_key.as_slice() > s
        } else {
            meta.largest.user_key.as_slice() >= s
        };
        if !after_or_at_start {
            return false;
        }
    }
    if let Some(e) = end
        && meta.smallest.user_key.as_slice() > e
    {
        return false;
    }
    true
}

fn rdels_overlap_key_range(
    rdels: &FragmentedRangeTombstones,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> bool {
    if rdels.is_empty() {
        return false;
    }
    match (start, end) {
        (Some(s), Some(e)) => s <= e && rdels.overlaps_range(s, e, false),
        (None, Some(e)) => rdels.spans()[0].start.as_slice() <= e,
        (Some(s), None) => rdels.spans().last().is_some_and(|t| t.end.as_slice() > s),
        (None, None) => true,
    }
}

fn raw_rdel_overlaps_key_range(
    rt: &RangeTombstone,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> bool {
    if rt.start >= rt.end {
        return false;
    }
    if let Some(s) = start
        && rt.end.as_slice() <= s
    {
        return false;
    }
    if let Some(e) = end
        && rt.start.as_slice() > e
    {
        return false;
    }
    true
}

fn memtable_overlaps_key_range(
    cf: &ColumnFamilyEngine,
    start: Option<&[u8]>,
    end: Option<&[u8]>,
) -> bool {
    if rdels_overlap_key_range(&cf.memtable_range_dels, start, end) {
        return true;
    }
    let first = match start {
        Some(s) => cf
            .memtable
            .entries
            .range(
                InternalKey::new(
                    s.to_vec(),
                    crate::keys::MAX_SEQUENCE_NUMBER,
                    ValueType::Unknown,
                )..,
            )
            .next(),
        None => cf.memtable.entries.iter().next(),
    };
    match first {
        Some((ik, _)) => end.is_none_or(|e| ik.user_key.as_slice() <= e),
        None => false,
    }
}

fn level_has_overlap(lvl: &[Arc<OpenedSst>]) -> bool {
    lvl.windows(2)
        .any(|w| sst_bounds_overlap(&w[0].meta, &w[1].meta))
}

fn level_is_strictly_disjoint(lvl: &[Arc<OpenedSst>]) -> bool {
    lvl.windows(2)
        .all(|w| !sst_bounds_overlap(&w[0].meta, &w[1].meta))
}

struct DbState {
    last_sequence: u64,
    active_wal_number: u64,
    active_wal_dir_synced: bool,
    live_wals: Vec<u64>,
    unsynced_live_wals: BTreeSet<u64>,
    wal_writer: Option<LogWriter<BufWriter<HookedFile>>>,
    write_poisoned: Option<String>,
    cfs: BTreeMap<String, ColumnFamilyEngine>,
}

impl DbState {
    fn check_writable(&self, read_only: bool) -> Result<()> {
        if read_only {
            return Err(Error::Unsupported("database is read-only".into()));
        }
        if let Some(reason) = &self.write_poisoned {
            return Err(Error::Io(std::io::Error::other(format!(
                "database write path poisoned after I/O failure; reopen required: {reason}"
            ))));
        }
        Ok(())
    }

    fn poison_writes(&mut self, err: &Error) {
        if self.write_poisoned.is_none() {
            self.write_poisoned = Some(err.to_string());
        }
    }

    fn cf(&self, name: &str) -> Result<&ColumnFamilyEngine> {
        self.cfs
            .get(name)
            .ok_or_else(|| Error::NotFound(format!("column family {name:?} not found")))
    }
}

/// Interior-synchronized RocksDB 10.x-compatible database handle.
///
/// Lock hierarchy (always acquire in this order, never reverse):
/// `compact_lock` -> `write_lock` -> `state` -> `blob_readers`.
pub struct Db {
    dir: PathBuf,
    memory: bool,
    read_only: bool,
    manifest_name: String,
    next_file_number: AtomicU64,
    wal_recovery_corruption: Option<String>,
    cf_id_to_name: HashMap<u32, String>,
    compact_lock: Mutex<()>,
    write_lock: Mutex<()>,
    state: RwLock<DbState>,
    blob_readers: Mutex<HashMap<u64, Arc<BlobFileReader>>>,
    write_buffer_bytes: AtomicUsize,
    blob_file_size: AtomicU64,
    target_sst_bytes: AtomicUsize,
    sync_on_flush: AtomicBool,
    cancel_compaction: AtomicBool,
    // Declared last so WAL, SST, and blob file handles drop before `LOCK` is released.
    _lock_file: Option<LockGuard>,
}

impl Db {
    /// Opens an existing RocksDB directory read-only, replaying any live WAL files.
    pub fn open_read_only(dir: &Path) -> Result<Self> {
        Self::open_internal(dir, &[], true)
    }

    /// Opens or creates a RocksDB-10.x-compatible directory for read/write with the listed
    /// non-default column families (e.g. `&["corestore"]`).
    pub fn open_rw(dir: &Path, cf_names: &[&str]) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        Self::open_internal(dir, cf_names, false)
    }

    /// Creates a process-local in-memory database; touches no files on disk.
    pub fn open_memory(cf_names: &[&str]) -> Result<Self> {
        let mut cfs = BTreeMap::new();
        let mut cf_id_to_name = HashMap::new();
        let mut insert_cf = |id: u32, name: &str| {
            cf_id_to_name.insert(id, name.to_string());
            cfs.insert(
                name.to_string(),
                ColumnFamilyEngine {
                    id,
                    log_number: 0,
                    memtable: MemTable::default(),
                    memtable_bytes: 0,
                    levels: (0..7).map(|_| Vec::new()).collect(),
                    l1_has_overlap: false,
                    blob_files: BTreeMap::new(),
                    sst_range_dels: FragmentedRangeTombstones::default(),
                    memtable_range_dels: FragmentedRangeTombstones::default(),
                    next_epoch: 1,
                },
            );
        };
        insert_cf(0, "default");
        for (idx, &name) in cf_names.iter().enumerate() {
            insert_cf((idx as u32) + 1, name);
        }
        Ok(Self {
            dir: PathBuf::new(),
            memory: true,
            read_only: false,
            manifest_name: String::new(),
            next_file_number: AtomicU64::new(1),
            wal_recovery_corruption: None,
            cf_id_to_name,
            compact_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
            state: RwLock::new(DbState {
                last_sequence: 0,
                active_wal_number: 0,
                active_wal_dir_synced: true,
                live_wals: Vec::new(),
                unsynced_live_wals: BTreeSet::new(),
                wal_writer: None,
                write_poisoned: None,
                cfs,
            }),
            blob_readers: Mutex::new(HashMap::new()),
            write_buffer_bytes: AtomicUsize::new(DEFAULT_WRITE_BUFFER_BYTES),
            blob_file_size: AtomicU64::new(DEFAULT_BLOB_FILE_SIZE),
            target_sst_bytes: AtomicUsize::new(DEFAULT_TARGET_L1_SST_BYTES),
            sync_on_flush: AtomicBool::new(true),
            cancel_compaction: AtomicBool::new(false),
            _lock_file: None,
        })
    }

    pub fn set_blob_file_size(&self, bytes: u64) {
        self.blob_file_size
            .store(bytes.max(64 * 1024), Ordering::Relaxed);
    }

    pub fn set_write_buffer_size(&self, bytes: usize) {
        self.write_buffer_bytes
            .store(bytes.max(64 * 1024), Ordering::Relaxed);
    }

    /// Sets the target raw payload size per non-overlapping L1 SST file.
    pub fn set_target_sst_size(&self, bytes: usize) {
        self.target_sst_bytes
            .store(bytes.max(4 * 1024), Ordering::Relaxed);
    }

    /// Controls whether routine memtable flushes and compactions invoke `sync_data()`
    /// (which issues `F_FULLFSYNC` on macOS). Explicit `flush_wal(true)` always syncs.
    pub fn set_sync_on_flush(&self, sync: bool) {
        self.sync_on_flush.store(sync, Ordering::Relaxed);
    }

    /// Signals any in-flight compaction to stop cooperatively at the next checkpoint
    /// without poisoning writes or modifying MANIFEST.
    pub fn cancel_compaction(&self) {
        self.cancel_compaction.store(true, Ordering::Release);
    }

    fn is_compaction_cancelled(&self) -> bool {
        self.cancel_compaction.load(Ordering::Acquire)
    }

    fn compaction_cancelled_err() -> Error {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "compaction cancelled",
        ))
    }

    fn alloc_file_number(&self) -> u64 {
        self.next_file_number.fetch_add(1, Ordering::SeqCst)
    }

    fn poison_on_err<T>(&self, res: Result<T>) -> Result<T> {
        if let Err(ref err) = res {
            self.state
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .poison_writes(err);
        }
        res
    }

    fn open_internal(dir: &Path, requested_cfs: &[&str], read_only: bool) -> Result<Self> {
        let lock_file = if read_only {
            None
        } else {
            Some(LockGuard::acquire(&dir.join("LOCK"))?)
        };

        let current_path = dir.join("CURRENT");
        if !current_path.exists() {
            if read_only {
                return Err(Error::NotFound("CURRENT missing in read-only open".into()));
            }
            manifest_writer::create_new_manifest(dir, requested_cfs)?;
        }

        let manifest_name = std::fs::read_to_string(&current_path)?.trim().to_string();
        let mut version = VersionState::load(dir)?;

        // On writable open, repair any physically truncated MANIFEST tail and durably
        // establish the selected MANIFEST state before appending new edits or retiring
        // obsolete WAL/SST/blob files.
        if !read_only {
            let mf_path = dir.join(&manifest_name);
            let mf = OpenOptions::new().write(true).open(&mf_path)?;
            if version.manifest_valid_len < version.manifest_file_len {
                fs_ops::set_len(
                    &mf,
                    &mf_path,
                    IoTarget::Manifest,
                    version.manifest_valid_len as u64,
                )?;
            }
            fs_ops::sync_data(&mf, &mf_path, IoTarget::Manifest)?;
            manifest_writer::sync_dir(dir)?;
        }

        // Create any missing requested column families in MANIFEST.
        if !read_only {
            let max_existing = version.column_families.keys().copied().max().unwrap_or(0);
            if version.max_column_family < max_existing {
                version.max_column_family = max_existing;
            }
            let mut missing = Vec::new();
            for &name in requested_cfs {
                if !version.cf_by_name.contains_key(name) {
                    version.max_column_family += 1;
                    let cf_id = version.max_column_family;
                    missing.push(VersionEditBuilder {
                        comparator: Some("leveldb.BytewiseComparator".to_string()),
                        persist_udt: Some(true),
                        column_family: cf_id,
                        column_family_add: Some(name.to_string()),
                        max_column_family: Some(version.max_column_family),
                        log_number: Some(0),
                        ..Default::default()
                    });
                }
            }
            if !missing.is_empty() {
                manifest_writer::append_edits(dir, &manifest_name, &missing)?;
                version = VersionState::load(dir)?;
            }
        }

        // Collect existing WAL files sorted by file number.
        let mut wal_files: Vec<(u64, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some(stem) = s.strip_suffix(".log")
                && let Ok(num) = stem.parse::<u64>()
            {
                wal_files.push((num, entry.path()));
            }
        }
        wal_files.sort_by_key(|(num, _)| *num);

        let newest_wal_num = wal_files.last().map(|(num, _)| *num);
        let mut last_sequence = version.last_sequence;
        let mut next_file_number = version.next_file_number;
        for (wal_num, _) in &wal_files {
            if *wal_num >= next_file_number {
                next_file_number = *wal_num + 1;
            }
        }

        let mut cfs = BTreeMap::new();
        let mut cf_id_to_name = HashMap::new();
        for cf_state in version.column_families.values() {
            let mut max_epoch = 0u64;
            let mut opened_levels = Vec::with_capacity(cf_state.levels.len());
            for lvl in &cf_state.levels {
                let mut opened = Vec::with_capacity(lvl.len());
                for meta in lvl {
                    max_epoch = max_epoch.max(meta.epoch_number);
                    if meta.number >= next_file_number {
                        next_file_number = meta.number + 1;
                    }
                    let sst_path = dir.join(format!("{:06}.sst", meta.number));
                    let reader = Arc::new(SstReader::open(&sst_path)?);
                    opened.push(Arc::new(OpenedSst {
                        meta: meta.clone(),
                        reader,
                    }));
                }
                opened_levels.push(opened);
            }
            for &bnum in cf_state.blob_files.keys() {
                if bnum >= next_file_number {
                    next_file_number = bnum + 1;
                }
            }

            let mut engine = ColumnFamilyEngine {
                id: cf_state.id,
                log_number: cf_state.log_number,
                memtable: MemTable::default(),
                memtable_bytes: 0,
                levels: opened_levels,
                l1_has_overlap: false,
                blob_files: cf_state.blob_files.clone(),
                sst_range_dels: FragmentedRangeTombstones::default(),
                memtable_range_dels: FragmentedRangeTombstones::default(),
                next_epoch: max_epoch + 1,
            };
            engine.refresh_l1_overlap();
            cf_id_to_name.insert(cf_state.id, cf_state.name.clone());
            cfs.insert(cf_state.name.clone(), engine);
        }

        // Replay live WAL files in ascending order with RocksDB POINT_IN_TIME semantics:
        // a torn tail on the newest WAL is repaired; any other WAL corruption stops replay
        // across all CFs at the first bad record, reports it, and opens cleanly.
        let min_cf_log = cfs.values().map(|c| c.log_number).min().unwrap_or(0);
        let mut torn_newest_wal: Option<(PathBuf, usize)> = None;
        let mut wal_recovery_corruption: Option<String> = None;

        'wal_replay: for (wal_num, wal_path) in &wal_files {
            if *wal_num < min_cf_log {
                continue;
            }
            let bytes = std::fs::read(wal_path)?;
            let allow_tail = Some(*wal_num) == newest_wal_num;
            let scan = crate::log::read_records_until_fault(&bytes, allow_tail);

            for rec in scan.records {
                let ops = match wal::decode_write_batch(&rec) {
                    Ok(ops) => ops,
                    Err(err @ Error::Unsupported(_)) => return Err(err),
                    Err(err) => {
                        let msg = format!(
                            "wal {:06}.log point-in-time recovery stopped at corrupt WriteBatch: {err}",
                            wal_num
                        );
                        eprintln!("tinyrocks: {msg}");
                        wal_recovery_corruption = Some(msg);
                        break 'wal_replay;
                    }
                };
                for seq_op in ops {
                    let cf_id = match &seq_op.op {
                        BatchOp::Put { cf_id, .. }
                        | BatchOp::Delete { cf_id, .. }
                        | BatchOp::DeleteRange { cf_id, .. } => *cf_id,
                    };
                    if let Some(cf_name) = cf_id_to_name.get(&cf_id)
                        && let Some(cf) = cfs.get_mut(cf_name)
                        && *wal_num >= cf.log_number
                    {
                        wal::apply_op_to_memtable(&mut cf.memtable, seq_op.seqno, &seq_op.op);
                    }
                    if seq_op.seqno > last_sequence {
                        last_sequence = seq_op.seqno;
                    }
                }
            }

            if let Some(err) = scan.fault {
                let msg = format!(
                    "wal {:06}.log point-in-time recovery stopped at corrupt record (valid prefix {} of {} bytes): {err}",
                    wal_num,
                    scan.valid_len,
                    bytes.len()
                );
                eprintln!("tinyrocks: {msg}");
                wal_recovery_corruption = Some(msg);
                break;
            }
            if allow_tail && scan.valid_len < bytes.len() {
                torn_newest_wal = Some((wal_path.clone(), scan.valid_len));
            }
        }

        for cf in cfs.values_mut() {
            let mut memtable_bytes = 0usize;
            for (k, v) in &cf.memtable.entries {
                memtable_bytes += k.user_key.len() + 8;
                if let MemValue::Value(b) = v {
                    memtable_bytes += b.len();
                }
            }
            for rdel in &cf.memtable.range_dels {
                memtable_bytes += rdel.start.len() + rdel.end.len() + 8;
            }
            cf.memtable_bytes = memtable_bytes;
            cf.rebuild_all_range_dels();
        }

        // Open a fresh WAL file for new writes when read-write.
        let (active_wal_number, live_wals, unsynced_live_wals, wal_writer) = if read_only {
            (0, Vec::new(), BTreeSet::new(), None)
        } else if wal_recovery_corruption.is_some() {
            let mut flushed_by_cf: Vec<(String, FlushedMemtable, Arc<SstReader>)> = Vec::new();
            for (cf_name, cf) in &cfs {
                if cf.memtable.entries.is_empty() && cf.memtable.range_dels.is_empty() {
                    continue;
                }
                let entries: Vec<(InternalKey, MemValue)> = cf
                    .memtable
                    .entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let mem_rdels =
                    FragmentedRangeTombstones::from_tombstones(cf.memtable.range_dels.clone());
                let flushed = write_memtable_files(
                    dir,
                    &mut next_file_number,
                    DEFAULT_BLOB_FILE_SIZE,
                    true,
                    cf.id,
                    cf_name,
                    cf.next_epoch,
                    entries,
                    mem_rdels.spans(),
                )?;
                let sst_path = dir.join(format!("{:06}.sst", flushed.sst_meta.number));
                let reader = Arc::new(SstReader::open(&sst_path)?);
                flushed_by_cf.push((cf_name.clone(), flushed, reader));
            }

            let wal_num = next_file_number;
            next_file_number += 1;
            let wal_path = dir.join(format!("{wal_num:06}.log"));
            let wal_file = HookedFile::new(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&wal_path)?,
                &wal_path,
                IoTarget::Wal,
            );
            manifest_writer::sync_dir(dir)?;

            let mut edits: Vec<VersionEditBuilder> = Vec::with_capacity(cfs.len());
            let mut flushed_map: HashMap<String, usize> = HashMap::new();
            for (idx, (cf_name, _, _)) in flushed_by_cf.iter().enumerate() {
                flushed_map.insert(cf_name.clone(), idx);
            }
            for (cf_name, cf) in &cfs {
                let mut edit = VersionEditBuilder {
                    column_family: cf.id,
                    log_number: Some(wal_num),
                    ..Default::default()
                };
                if let Some(&idx) = flushed_map.get(cf_name) {
                    let flushed = &flushed_by_cf[idx].1;
                    edit.new_files.push(flushed.sst_meta.clone());
                    for bs in &flushed.finished_blobs {
                        edit.blob_additions.push((
                            bs.file_number,
                            bs.total_blob_count,
                            bs.total_blob_bytes,
                        ));
                    }
                }
                edits.push(edit);
            }
            if let Some(last_edit) = edits.last_mut() {
                last_edit.next_file_number = Some(next_file_number);
                last_edit.last_sequence = Some(last_sequence);
            }
            manifest_writer::append_edits_with_sync(dir, &manifest_name, &edits, true)?;

            for (cf_name, flushed, reader) in flushed_by_cf {
                if let Some(cf) = cfs.get_mut(&cf_name) {
                    cf.memtable.entries.clear();
                    cf.memtable.range_dels.clear();
                    cf.memtable_bytes = 0;
                    cf.next_epoch += 1;
                    if cf.levels.is_empty() {
                        cf.levels.push(Vec::new());
                    }
                    cf.levels[0].insert(
                        0,
                        Arc::new(OpenedSst {
                            meta: flushed.sst_meta,
                            reader,
                        }),
                    );
                    for bs in flushed.finished_blobs {
                        cf.blob_files.insert(
                            bs.file_number,
                            BlobFileMeta {
                                number: bs.file_number,
                                total_blob_count: bs.total_blob_count,
                                total_blob_bytes: bs.total_blob_bytes,
                                garbage_blob_count: 0,
                                garbage_blob_bytes: 0,
                            },
                        );
                    }
                    cf.rebuild_all_range_dels();
                }
            }
            for cf in cfs.values_mut() {
                cf.log_number = wal_num;
            }

            // Retire only the obsolete WALs strictly after MANIFEST + SSTs are durable.
            for (old_wal_num, old_wal_path) in &wal_files {
                if *old_wal_num < wal_num {
                    let _ = fs_ops::remove_file(old_wal_path, IoTarget::Wal);
                }
            }

            (
                wal_num,
                vec![wal_num],
                BTreeSet::new(),
                Some(LogWriter::new(
                    BufWriter::with_capacity(WAL_BUF_BYTES, wal_file),
                    0,
                )),
            )
        } else {
            if let Some((ref wal_path, valid_len)) = torn_newest_wal {
                let wf = OpenOptions::new().write(true).open(wal_path)?;
                fs_ops::set_len(&wf, wal_path, IoTarget::Wal, valid_len as u64)?;
                fs_ops::sync_data(&wf, wal_path, IoTarget::Wal)?;
                manifest_writer::sync_dir(dir)?;
            }
            let wal_num = next_file_number;
            next_file_number += 1;
            let wal_path = dir.join(format!("{wal_num:06}.log"));
            let wal_file = HookedFile::new(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&wal_path)?,
                &wal_path,
                IoTarget::Wal,
            );
            manifest_writer::sync_dir(dir)?;
            cleanup_orphan_files(dir, &cfs, wal_num);
            let min_cf_log = cfs.values().map(|c| c.log_number).min().unwrap_or(0);
            let mut live: Vec<u64> = wal_files
                .iter()
                .map(|(num, _)| *num)
                .filter(|&num| num >= min_cf_log)
                .collect();
            let unsynced: BTreeSet<u64> = live.iter().copied().collect();
            live.push(wal_num);
            (
                wal_num,
                live,
                unsynced,
                Some(LogWriter::new(
                    BufWriter::with_capacity(WAL_BUF_BYTES, wal_file),
                    0,
                )),
            )
        };

        Ok(Self {
            dir: dir.to_path_buf(),
            memory: false,
            read_only,
            manifest_name,
            next_file_number: AtomicU64::new(next_file_number),
            wal_recovery_corruption,
            cf_id_to_name,
            compact_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
            state: RwLock::new(DbState {
                last_sequence,
                active_wal_number,
                active_wal_dir_synced: true,
                live_wals,
                unsynced_live_wals,
                wal_writer,
                write_poisoned: None,
                cfs,
            }),
            blob_readers: Mutex::new(HashMap::new()),
            write_buffer_bytes: AtomicUsize::new(DEFAULT_WRITE_BUFFER_BYTES),
            blob_file_size: AtomicU64::new(DEFAULT_BLOB_FILE_SIZE),
            target_sst_bytes: AtomicUsize::new(DEFAULT_TARGET_L1_SST_BYTES),
            sync_on_flush: AtomicBool::new(true),
            cancel_compaction: AtomicBool::new(false),
            _lock_file: lock_file,
        })
    }

    /// Returns a diagnostic message if point-in-time WAL recovery stopped at a corrupt WAL
    /// record while opening this database.
    pub fn wal_recovery_corruption(&self) -> Option<&str> {
        self.wal_recovery_corruption.as_deref()
    }

    pub fn cf_id(&self, cf_name: &str) -> Result<u32> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Ok(state.cf(cf_name)?.id)
    }

    /// Number of L0 SST files currently in `cf_name` (useful for diagnostics/tests).
    pub fn l0_file_count(&self, cf_name: &str) -> Result<usize> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Ok(state.cf(cf_name)?.levels.first().map_or(0, Vec::len))
    }

    /// Number of L1 SST files currently in `cf_name` (useful for diagnostics/tests).
    pub fn l1_file_count(&self, cf_name: &str) -> Result<usize> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Ok(state.cf(cf_name)?.levels.get(1).map_or(0, Vec::len))
    }

    /// Total raw range-tombstone entries stored across all SSTs in `cf_name` (diagnostics/tests).
    pub fn total_sst_range_tombstone_count(&self, cf_name: &str) -> Result<usize> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let cf = state.cf(cf_name)?;
        Ok(cf
            .levels
            .iter()
            .flat_map(|lvl| lvl.iter())
            .map(|sst| sst.reader.range_dels.len())
            .sum())
    }

    pub fn live_blob_file_size(&self, cf_name: &str) -> Result<u64> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let cf = state.cf(cf_name)?;
        if self.memory {
            let mut latest: BTreeMap<&[u8], (u64, &MemValue)> = BTreeMap::new();
            for (ik, mv) in &cf.memtable.entries {
                latest
                    .entry(ik.user_key.as_slice())
                    .and_modify(|e| {
                        if ik.seqno > e.0 {
                            *e = (ik.seqno, mv);
                        }
                    })
                    .or_insert((ik.seqno, mv));
            }
            let mut sst_cur = cf.sst_range_dels.cursor();
            let mut mem_cur = cf.memtable_range_dels.cursor();
            let total: u64 = latest
                .into_iter()
                .filter_map(|(k, (seq, mv))| {
                    let tomb = sst_cur
                        .max_covering_seqno(k)
                        .max(mem_cur.max_covering_seqno(k));
                    if tomb.is_some_and(|t| t >= seq) {
                        return None;
                    }
                    match mv {
                        MemValue::Value(v) if v.len() >= MIN_BLOB_SIZE => {
                            Some(BLOB_RECORD_HEADER_SIZE + (k.len() + v.len()) as u64)
                        }
                        _ => None,
                    }
                })
                .sum();
            return Ok(total);
        }
        Ok(cf.live_blob_file_size())
    }

    pub fn live_blob_file_garbage_size(&self, cf_name: &str) -> Result<u64> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Ok(state.cf(cf_name)?.live_blob_file_garbage_size())
    }

    pub fn write_batch(&self, batch: &WriteBatch, disable_wal: bool) -> Result<()> {
        let mut l0_to_compact: Vec<String> = Vec::new();
        {
            let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let cfs_to_flush = {
                let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
                state.check_writable(self.read_only)?;
                if batch.is_empty() {
                    return Ok(());
                }

                let first_seq = state.last_sequence + 1;
                if !disable_wal && !self.memory {
                    let Some(w) = state.wal_writer.as_mut() else {
                        let err = Error::Io(std::io::Error::other(
                            "WAL writer missing on writable disk database",
                        ));
                        state.poison_writes(&err);
                        return Err(err);
                    };
                    let encoded = wal::encode_write_batch(first_seq, &batch.ops);
                    if let Err(err) = w.add_record(&encoded).and_then(|()| w.flush()) {
                        state.poison_writes(&err);
                        return Err(err);
                    }
                    let active_wal = state.active_wal_number;
                    state.unsynced_live_wals.insert(active_wal);
                }

                let write_buffer_bytes = self.write_buffer_bytes.load(Ordering::Relaxed);
                let mut seq = first_seq;
                let mut cfs_to_flush: Vec<String> = Vec::new();
                let mut cfs_with_rdel: Vec<String> = Vec::new();
                for op in &batch.ops {
                    let cf_id = match op {
                        BatchOp::Put { cf_id, .. }
                        | BatchOp::Delete { cf_id, .. }
                        | BatchOp::DeleteRange { cf_id, .. } => *cf_id,
                    };
                    let cf_name = self
                        .cf_id_to_name
                        .get(&cf_id)
                        .ok_or_else(|| Error::NotFound(format!("unknown cf id {cf_id}")))?
                        .clone();
                    let cf = state.cfs.get_mut(&cf_name).unwrap();
                    match op {
                        BatchOp::Put { key, value, .. } => {
                            cf.memtable_bytes += key.len() + 8 + value.len();
                            cf.memtable.entries.insert(
                                InternalKey::new(key.clone(), seq, ValueType::Value),
                                MemValue::Value(value.clone()),
                            );
                        }
                        BatchOp::Delete { key, .. } => {
                            cf.memtable_bytes += key.len() + 8;
                            cf.memtable.entries.insert(
                                InternalKey::new(key.clone(), seq, ValueType::Deletion),
                                MemValue::Deletion,
                            );
                        }
                        BatchOp::DeleteRange { start, end, .. } => {
                            cf.memtable_bytes += start.len() + end.len() + 8;
                            cf.memtable.range_dels.push(RangeTombstone {
                                start: start.clone(),
                                end: end.clone(),
                                seqno: seq,
                            });
                            if !cfs_with_rdel.contains(&cf_name) {
                                cfs_with_rdel.push(cf_name.clone());
                            }
                        }
                    }
                    if cf.memtable_bytes >= write_buffer_bytes && !cfs_to_flush.contains(&cf_name) {
                        cfs_to_flush.push(cf_name);
                    }
                    seq += 1;
                }
                for cf_name in cfs_with_rdel {
                    if let Some(cf) = state.cfs.get_mut(&cf_name) {
                        cf.rebuild_memtable_range_dels();
                    }
                }
                state.last_sequence = seq - 1;
                cfs_to_flush
            };

            if !self.memory {
                for cf_name in cfs_to_flush {
                    if self.flush_cf_with_write_lock(&cf_name)? {
                        l0_to_compact.push(cf_name);
                    }
                }
            }
        }

        // Run incremental L0->L1 merge outside `write_lock` so lock hierarchy stays
        // `compact_lock` -> `write_lock` -> `state`.
        for cf_name in l0_to_compact {
            self.try_compact_l0_to_l1(&cf_name)?;
        }
        Ok(())
    }

    pub fn flush_wal(&self, sync: bool) -> Result<()> {
        if self.read_only || self.memory {
            return Ok(());
        }
        let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.check_writable(self.read_only)?;
        let Some(w) = state.wal_writer.as_mut() else {
            let err = Error::Io(std::io::Error::other(
                "WAL writer missing on writable disk database",
            ));
            state.poison_writes(&err);
            return Err(err);
        };
        if let Err(err) = w.flush() {
            state.poison_writes(&err);
            return Err(err);
        }
        if sync {
            if let Err(err) = w.get_ref().get_ref().sync_data().map_err(Error::from) {
                state.poison_writes(&err);
                return Err(err);
            }
            let active_wal = state.active_wal_number;
            state.unsynced_live_wals.remove(&active_wal);
            // Sync any still-live prior WAL files retained for other column families.
            let prior_wals: Vec<u64> = state.unsynced_live_wals.iter().copied().collect();
            for wal_num in prior_wals {
                let wal_path = self.dir.join(format!("{wal_num:06}.log"));
                let sync_res = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .and_then(|f| fs_ops::sync_data(&f, &wal_path, IoTarget::Wal))
                    .map_err(Error::from);
                if let Err(err) = sync_res {
                    state.poison_writes(&err);
                    return Err(err);
                }
                state.unsynced_live_wals.remove(&wal_num);
            }
            if !state.active_wal_dir_synced {
                if let Err(err) = manifest_writer::sync_dir(&self.dir) {
                    state.poison_writes(&err);
                    return Err(err);
                }
                state.active_wal_dir_synced = true;
            }
        }
        Ok(())
    }

    /// Flushes the column family's memtable into a format-v6 L0 SST + integrated `.blob` file,
    /// commits to `MANIFEST`, and rotates the WAL.
    pub fn flush_cf(&self, cf_name: &str) -> Result<()> {
        let should_compact_l0 = {
            let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.flush_cf_with_write_lock(cf_name)?
        };
        if should_compact_l0 {
            self.try_compact_l0_to_l1(cf_name)?;
        }
        Ok(())
    }

    fn flush_cf_without_l0_compact(&self, cf_name: &str) -> Result<()> {
        let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self.flush_cf_with_write_lock(cf_name)?;
        Ok(())
    }

    fn flush_cf_if_overlaps_without_l0_compact(
        &self,
        cf_name: &str,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
    ) -> Result<()> {
        let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let overlaps = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            if self.memory {
                return Ok(());
            }
            let cf = state.cf(cf_name)?;
            memtable_overlaps_key_range(cf, start, end)
        };
        if overlaps {
            let _ = self.flush_cf_with_write_lock(cf_name)?;
        }
        Ok(())
    }

    /// Flushes `cf_name` while the caller holds `self.write_lock`. Releases `self.state` while
    /// writing SST/blob outputs so concurrent readers are not blocked on disk I/O.
    /// Returns `true` if L0 reached `L0_COMPACTION_TRIGGER`.
    fn flush_cf_with_write_lock(&self, cf_name: &str) -> Result<bool> {
        let (cf_id, mem_entries, mem_rdels, epoch) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            if self.memory {
                return Ok(false);
            }
            let cf = state.cf(cf_name)?;
            if cf.memtable.entries.is_empty() && cf.memtable.range_dels.is_empty() {
                return Ok(false);
            }
            let entries: Vec<(InternalKey, MemValue)> = cf
                .memtable
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let rdels = cf.memtable_range_dels.spans().to_vec();
            (cf.id, entries, rdels, cf.next_epoch)
        };

        let sync_on_flush = self.sync_on_flush.load(Ordering::Relaxed);
        let blob_file_size = self.blob_file_size.load(Ordering::Relaxed);
        let write_res = write_memtable_files_atomic(
            &self.dir,
            &self.next_file_number,
            blob_file_size,
            sync_on_flush,
            cf_id,
            cf_name,
            epoch,
            mem_entries,
            &mem_rdels,
        );
        let FlushedMemtable {
            sst_meta,
            finished_blobs,
        } = self.poison_on_err(write_res)?;
        let sst_num = sst_meta.number;

        // Open the newly written SST before publishing its MANIFEST edit (still outside state lock).
        let reader = Arc::new(SstReader::open(
            &self.dir.join(format!("{sst_num:06}.sst")),
        )?);

        let obsolete_wals: Vec<u64> = {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;

            // Flush and (when `sync_on_flush` is enabled) sync the outgoing WAL and any other
            // still-live unsynced WALs BEFORE creating the replacement WAL file or committing
            // MANIFEST, so every older WAL is whole on disk before any newer WAL exists.
            if let Some(w) = state.wal_writer.as_mut() {
                if let Err(err) = w.flush() {
                    state.poison_writes(&err);
                    return Err(err);
                }
                if sync_on_flush {
                    if let Err(err) = w.get_ref().get_ref().sync_data().map_err(Error::from) {
                        state.poison_writes(&err);
                        return Err(err);
                    }
                    let active_wal = state.active_wal_number;
                    state.unsynced_live_wals.remove(&active_wal);
                }
            }
            if sync_on_flush {
                let prior_wals: Vec<u64> = state.unsynced_live_wals.iter().copied().collect();
                for wal_num in prior_wals {
                    let wal_path = self.dir.join(format!("{wal_num:06}.log"));
                    let sync_res = OpenOptions::new()
                        .write(true)
                        .open(&wal_path)
                        .and_then(|f| fs_ops::sync_data(&f, &wal_path, IoTarget::Wal))
                        .map_err(Error::from);
                    if let Err(err) = sync_res {
                        state.poison_writes(&err);
                        return Err(err);
                    }
                    state.unsynced_live_wals.remove(&wal_num);
                }
            }

            // Create the replacement WAL file before syncing directory entries, but do not
            // install it into `state.wal_writer` until the MANIFEST edit is durably published.
            let new_wal_num = self.alloc_file_number();
            let new_wal_path = self.dir.join(format!("{new_wal_num:06}.log"));
            let new_wal_file = HookedFile::new(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&new_wal_path)?,
                &new_wal_path,
                IoTarget::Wal,
            );
            // Sync directory entries for the new blob, SST, and WAL files before MANIFEST references them.
            if sync_on_flush && let Err(err) = manifest_writer::sync_dir(&self.dir) {
                state.poison_writes(&err);
                return Err(err);
            }

            let mut edit = VersionEditBuilder {
                column_family: cf_id,
                log_number: Some(new_wal_num),
                next_file_number: Some(self.next_file_number.load(Ordering::SeqCst)),
                last_sequence: Some(state.last_sequence),
                new_files: vec![sst_meta.clone()],
                ..Default::default()
            };
            for bs in &finished_blobs {
                edit.blob_additions.push((
                    bs.file_number,
                    bs.total_blob_count,
                    bs.total_blob_bytes,
                ));
            }

            // Advance `log_number` for any other column family whose memtable is currently empty
            // (such as an unused `default` CF), matching RocksDB so obsolete WAL files are unlinked.
            let mut edits = vec![edit];
            let empty_other_cfs: Vec<(String, u32)> = state
                .cfs
                .iter()
                .filter(|(name, c)| {
                    name.as_str() != cf_name
                        && c.memtable.entries.is_empty()
                        && c.memtable.range_dels.is_empty()
                        && c.log_number < new_wal_num
                })
                .map(|(name, c)| (name.clone(), c.id))
                .collect();
            for (_, other_id) in &empty_other_cfs {
                edits.push(VersionEditBuilder {
                    column_family: *other_id,
                    log_number: Some(new_wal_num),
                    ..Default::default()
                });
            }
            if let Err(err) = manifest_writer::append_edits_with_sync(
                &self.dir,
                &self.manifest_name,
                &edits,
                sync_on_flush,
            ) {
                state.poison_writes(&err);
                return Err(err);
            }

            // Install the replacement WAL and update in-memory state only after MANIFEST commit.
            state.wal_writer = Some(LogWriter::new(
                BufWriter::with_capacity(WAL_BUF_BYTES, new_wal_file),
                0,
            ));
            state.active_wal_number = new_wal_num;
            state.active_wal_dir_synced = sync_on_flush;
            state.live_wals.push(new_wal_num);

            let cf = state.cfs.get_mut(cf_name).unwrap();
            cf.memtable.entries.clear();
            cf.memtable.range_dels.clear();
            cf.memtable_range_dels = FragmentedRangeTombstones::default();
            cf.memtable_bytes = 0;
            cf.log_number = new_wal_num;
            cf.next_epoch += 1;
            if cf.levels.is_empty() {
                cf.levels.push(Vec::new());
            }
            cf.levels[0].insert(
                0,
                Arc::new(OpenedSst {
                    meta: sst_meta,
                    reader,
                }),
            );
            for bs in finished_blobs {
                cf.blob_files.insert(
                    bs.file_number,
                    BlobFileMeta {
                        number: bs.file_number,
                        total_blob_count: bs.total_blob_count,
                        total_blob_bytes: bs.total_blob_bytes,
                        garbage_blob_count: 0,
                        garbage_blob_bytes: 0,
                    },
                );
            }
            cf.rebuild_sst_range_dels();
            for (other_name, _) in empty_other_cfs {
                if let Some(other) = state.cfs.get_mut(&other_name) {
                    other.log_number = new_wal_num;
                }
            }

            let min_cf_log = state.cfs.values().map(|c| c.log_number).min().unwrap_or(0);
            let mut to_unlink = Vec::new();
            let state_ref = &mut *state;
            let unsynced = &mut state_ref.unsynced_live_wals;
            state_ref.live_wals.retain(|&num| {
                if num < min_cf_log && num != new_wal_num {
                    unsynced.remove(&num);
                    to_unlink.push(num);
                    false
                } else {
                    true
                }
            });
            to_unlink
        };

        for num in obsolete_wals {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{num:06}.log")), IoTarget::Wal);
        }

        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let should_compact = state.cfs.get(cf_name).is_some_and(|c| {
            c.levels
                .first()
                .is_some_and(|l0| l0.len() >= L0_COMPACTION_TRIGGER)
        });
        Ok(should_compact)
    }

    fn try_compact_l0_to_l1(&self, cf_name: &str) -> Result<()> {
        let Ok(_compact_guard) = self.compact_lock.try_lock() else {
            return Ok(());
        };
        if self.is_compaction_cancelled() {
            return Ok(());
        }
        // Inline L0->L1 compaction runs after the write/flush is already durably committed;
        // cooperative cancellation must not fail the already-committed write or flush.
        match self.compact_l0_to_l1_locked(cf_name) {
            Err(ref err) if is_cancelled_err(err) => Ok(()),
            res => res,
        }
    }

    /// Merges all L0 SSTs with overlapping L1 SSTs into size-bounded, non-overlapping
    /// L1 SSTs without copying live `.blob` files, rewriting unrelated key ranges,
    /// materializing the full DB in RAM, or holding the `state` write lock during I/O.
    fn compact_l0_to_l1_locked(&self, cf_name: &str) -> Result<()> {
        let (cf_id, epoch, is_bottommost, l0_snap, l1_snap, l1_has_overlap) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            let cf = state.cf(cf_name)?;
            let l0 = match cf.levels.first() {
                Some(l) if !l.is_empty() => l.clone(),
                _ => return Ok(()),
            };
            let l1 = cf.levels.get(1).cloned().unwrap_or_default();
            let is_bottommost = cf.levels.iter().skip(2).all(Vec::is_empty);
            (
                cf.id,
                cf.next_epoch,
                is_bottommost,
                l0,
                l1,
                cf.l1_has_overlap,
            )
        };

        // 1. Collect normalized L0 range tombstones and select overlapping L1 SSTs by streaming
        //    only L0 keys (never loading L0 values into a BTreeMap).
        let mut raw_l0_rdels = Vec::new();
        let mut deleted_l0_nums: HashSet<u64> = HashSet::with_capacity(l0_snap.len());
        let mut deleted_ssts: Vec<(u32, u64)> = Vec::with_capacity(l0_snap.len());
        for sst in &l0_snap {
            deleted_l0_nums.insert(sst.meta.number);
            deleted_ssts.push((0, sst.meta.number));
            raw_l0_rdels.extend(sst.reader.range_dels.iter().cloned());
        }
        let l0_rdels = FragmentedRangeTombstones::from_tombstones(raw_l0_rdels.iter().cloned());

        let mut selected_l1 = vec![false; l1_snap.len()];
        if !l1_snap.is_empty() {
            // Stream L0 keys to mark L1 SSTs that contain at least one actual L0 user key.
            let l0_runs: Vec<RunIter> = l0_snap
                .iter()
                .map(|s| RunIter::Single(Arc::clone(&s.reader).iter_owned()))
                .collect();
            let mut l0_iter = MergingSstIter::new(l0_runs)?;
            let mut last_ukey: Option<Vec<u8>> = None;
            let mut steps = 0usize;
            while let Some((ik, _val)) = l0_iter.next_entry()? {
                steps += 1;
                if steps.is_multiple_of(CANCEL_CHECK_INTERVAL) && self.is_compaction_cancelled() {
                    return Err(Self::compaction_cancelled_err());
                }
                if last_ukey.as_deref() == Some(ik.user_key.as_slice()) {
                    continue;
                }
                let key = ik.user_key.as_slice();
                if l1_has_overlap {
                    for (idx, sst) in l1_snap.iter().enumerate() {
                        if !selected_l1[idx] && sst_contains_user_key(&sst.meta, key) {
                            selected_l1[idx] = true;
                        }
                    }
                } else {
                    let mut pos =
                        l1_snap.partition_point(|s| s.meta.largest.user_key.as_slice() < key);
                    while let Some(sst) = l1_snap.get(pos) {
                        if key < sst.meta.smallest.user_key.as_slice() {
                            break;
                        }
                        if sst_contains_user_key(&sst.meta, key) {
                            selected_l1[pos] = true;
                        }
                        pos += 1;
                    }
                }
                last_ukey = Some(ik.user_key);
            }

            // Mark L1 SSTs overlapping any L0 range tombstone, treating RangeDeletion sentinel
            // `largest` bounds as exclusive so adjacent split shards do not chain-select.
            for (idx, sst) in l1_snap.iter().enumerate() {
                if !selected_l1[idx]
                    && l0_rdels.overlaps_range(
                        sst.meta.smallest.user_key.as_slice(),
                        sst.meta.largest.user_key.as_slice(),
                        is_range_del_sentinel(&sst.meta.largest),
                    )
                {
                    selected_l1[idx] = true;
                }
            }

            // Fixpoint expansion: if any selected L1 SST overlaps another L1 SST (e.g. a
            // legacy DB with unclipped range tombstones) or carries a range tombstone that
            // overlaps an unselected L1 SST, pull that L1 SST in so L1 heals cleanly back to
            // strictly non-overlapping shards on the very first compaction.
            let mut frontier: Vec<usize> = selected_l1
                .iter()
                .enumerate()
                .filter_map(|(i, &sel)| sel.then_some(i))
                .collect();
            while !frontier.is_empty() {
                let mut frontier_rdels = Vec::new();
                for &idx in &frontier {
                    frontier_rdels.extend(l1_snap[idx].reader.range_dels.iter().cloned());
                }
                let frag_frontier = FragmentedRangeTombstones::from_tombstones(frontier_rdels);
                let mut next_frontier = Vec::new();
                for (j, cand) in l1_snap.iter().enumerate() {
                    if selected_l1[j] {
                        continue;
                    }
                    let rdel_hit = frag_frontier.overlaps_range(
                        cand.meta.smallest.user_key.as_slice(),
                        cand.meta.largest.user_key.as_slice(),
                        is_range_del_sentinel(&cand.meta.largest),
                    );
                    let bound_hit = frontier
                        .iter()
                        .any(|&f_idx| sst_bounds_overlap(&cand.meta, &l1_snap[f_idx].meta));
                    if rdel_hit || bound_hit {
                        selected_l1[j] = true;
                        next_frontier.push(j);
                    }
                }
                frontier = next_frontier;
            }
        }

        let mut selected_l1_nums: HashSet<u64> = HashSet::new();
        let mut selected_l1_ssts: Vec<Arc<OpenedSst>> = Vec::new();
        let mut unselected_l1_bounds: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut all_raw_rdels = raw_l0_rdels;

        for (idx, sst) in l1_snap.iter().enumerate() {
            if selected_l1[idx] {
                selected_l1_nums.insert(sst.meta.number);
                deleted_ssts.push((1, sst.meta.number));
                all_raw_rdels.extend(sst.reader.range_dels.iter().cloned());
                selected_l1_ssts.push(Arc::clone(sst));
            } else {
                unselected_l1_bounds.push((
                    sst.meta.smallest.user_key.clone(),
                    sst.meta.largest.user_key.clone(),
                ));
            }
        }
        unselected_l1_bounds.sort_by(|a, b| a.0.cmp(&b.0));

        // Fragment, deduplicate, and coalesce all range tombstones in O(T log T).
        let merged_rdels = FragmentedRangeTombstones::from_tombstones(all_raw_rdels);
        let output_rdels = if is_bottommost {
            FragmentedRangeTombstones::default()
        } else {
            merged_rdels.clone()
        };

        // 2. Stream K-way merge over L0 + selected L1 directly into size-bounded L1 shards.
        let mut runs: Vec<RunIter> = Vec::with_capacity(l0_snap.len() + selected_l1_ssts.len());
        for sst in &l0_snap {
            runs.push(RunIter::Single(Arc::clone(&sst.reader).iter_owned()));
        }
        push_level_runs(&selected_l1_ssts, &mut runs);

        let sync_on_flush = self.sync_on_flush.load(Ordering::Relaxed);
        let target_sst_bytes = self.target_sst_bytes.load(Ordering::Relaxed);
        let mut shard_writer = StreamingL1ShardWriter::new(
            &self.dir,
            &self.next_file_number,
            sync_on_flush,
            target_sst_bytes,
            cf_id,
            cf_name,
            epoch,
            &output_rdels,
            &unselected_l1_bounds,
        );
        let mut dead_blobs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();

        let stream_res: Result<()> = (|| {
            let mut iter = MergingSstIter::new(runs)?;
            let mut rdel_cursor = merged_rdels.cursor();
            let mut current_key: Option<Vec<u8>> = None;
            let mut current_tomb_seq: Option<u64> = None;
            let mut kept_newest = false;
            let mut steps = 0usize;

            while let Some((ik, raw)) = iter.next_entry()? {
                steps += 1;
                if steps.is_multiple_of(CANCEL_CHECK_INTERVAL) && self.is_compaction_cancelled() {
                    return Err(Self::compaction_cancelled_err());
                }
                if current_key.as_deref() != Some(ik.user_key.as_slice()) {
                    current_tomb_seq = rdel_cursor.max_covering_seqno(&ik.user_key);
                    current_key = Some(ik.user_key.clone());
                    kept_newest = false;
                }
                let covered = current_tomb_seq.is_some_and(|t| t >= ik.seqno);
                if !kept_newest && !covered {
                    kept_newest = true;
                    match ik.value_type {
                        ValueType::Value | ValueType::BlobIndex => {
                            shard_writer.push(ik, raw)?;
                        }
                        ValueType::Deletion | ValueType::SingleDeletion if !is_bottommost => {
                            shard_writer.push(ik, raw)?;
                        }
                        _ => {}
                    }
                } else if ik.value_type == ValueType::BlobIndex
                    && let Ok(BlobIndex::Blob {
                        file_number, size, ..
                    }) = BlobIndex::decode(&raw)
                {
                    let rec_bytes = BLOB_RECORD_HEADER_SIZE + ik.user_key.len() as u64 + size;
                    let e = dead_blobs.entry(file_number).or_insert((0, 0));
                    e.0 += 1;
                    e.1 += rec_bytes;
                }
            }
            Ok(())
        })();

        if let Err(err) = stream_res {
            if is_cancelled_err(&err) {
                shard_writer.cleanup_uncommitted();
                return Err(err);
            }
            return self.poison_on_err(Err(err));
        }

        let (new_sst_metas, created_files) = match shard_writer.finish() {
            Ok(done) => done,
            Err(err) => return self.poison_on_err(Err(err)),
        };

        if self.is_compaction_cancelled() {
            cleanup_paths(&created_files);
            return Err(Self::compaction_cancelled_err());
        }

        if sync_on_flush && !new_sst_metas.is_empty() {
            self.poison_on_err(manifest_writer::sync_dir(&self.dir))?;
        }

        let mut new_opened = Vec::with_capacity(new_sst_metas.len());
        for meta in &new_sst_metas {
            let reader = Arc::new(SstReader::open(
                &self.dir.join(format!("{:06}.sst", meta.number)),
            )?);
            new_opened.push(Arc::new(OpenedSst {
                meta: meta.clone(),
                reader,
            }));
        }

        // 3. Brief atomic MANIFEST + in-memory version install under write_lock + state.write().
        let dead_blob_files: Vec<u64> = {
            let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            if self.is_compaction_cancelled() {
                drop(state);
                drop(_write_guard);
                cleanup_paths(&created_files);
                return Err(Self::compaction_cancelled_err());
            }

            let mut edit = VersionEditBuilder {
                column_family: cf_id,
                next_file_number: Some(self.next_file_number.load(Ordering::SeqCst)),
                last_sequence: Some(state.last_sequence),
                deleted_files: deleted_ssts.clone(),
                new_files: new_sst_metas,
                ..Default::default()
            };
            for (&bnum, &(gc, gb)) in &dead_blobs {
                edit.blob_garbages.push((bnum, gc, gb));
            }
            if let Err(err) = manifest_writer::append_edits_with_sync(
                &self.dir,
                &self.manifest_name,
                &[edit],
                sync_on_flush,
            ) {
                state.poison_writes(&err);
                return Err(err);
            }

            let cf = state.cfs.get_mut(cf_name).unwrap();
            // Remove only the exact snapshotted L0/L1 SSTs so concurrently flushed L0 SSTs survive.
            if let Some(l0) = cf.levels.first_mut() {
                l0.retain(|s| !deleted_l0_nums.contains(&s.meta.number));
            }
            if cf.levels.len() < 2 {
                cf.levels.resize_with(2, Vec::new);
            }
            cf.levels[1].retain(|s| !selected_l1_nums.contains(&s.meta.number));
            cf.levels[1].extend(new_opened);
            cf.levels[1].sort_by(|a, b| a.meta.smallest.user_key.cmp(&b.meta.smallest.user_key));
            cf.refresh_l1_overlap();
            cf.next_epoch += 1;

            for (&bnum, &(gc, gb)) in &dead_blobs {
                if let Some(meta) = cf.blob_files.get_mut(&bnum) {
                    meta.garbage_blob_count = meta.garbage_blob_count.saturating_add(gc);
                    meta.garbage_blob_bytes = meta.garbage_blob_bytes.saturating_add(gb);
                }
            }

            let unreferenced: Vec<u64> = cf
                .blob_files
                .iter()
                .filter(|(_, m)| {
                    m.garbage_blob_count >= m.total_blob_count && m.total_blob_count > 0
                })
                .map(|(bnum, _)| *bnum)
                .collect();
            for bnum in &unreferenced {
                cf.blob_files.remove(bnum);
            }
            cf.rebuild_sst_range_dels();

            if !unreferenced.is_empty() {
                let mut cache = self.blob_readers.lock().unwrap_or_else(|e| e.into_inner());
                for bnum in &unreferenced {
                    cache.remove(bnum);
                }
            }
            unreferenced
        };

        for (_, sst_num) in deleted_ssts {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{sst_num:06}.sst")), IoTarget::Sst);
        }
        for bnum in &dead_blob_files {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{bnum:06}.blob")), IoTarget::Blob);
        }

        Ok(())
    }

    fn compact_memory_cf_locked(&self, cf_name: &str) -> Result<()> {
        let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.check_writable(self.read_only)?;
        let cf = state
            .cfs
            .get_mut(cf_name)
            .ok_or_else(|| Error::NotFound(format!("column family {cf_name:?} not found")))?;
        let mut latest: BTreeMap<Vec<u8>, (u64, MemValue)> = BTreeMap::new();
        for (ik, mv) in std::mem::take(&mut cf.memtable.entries) {
            match latest.get_mut(&ik.user_key) {
                Some(e) if e.0 >= ik.seqno => {}
                Some(e) => *e = (ik.seqno, mv),
                None => {
                    latest.insert(ik.user_key, (ik.seqno, mv));
                }
            }
        }
        let rdels =
            FragmentedRangeTombstones::from_tombstones(std::mem::take(&mut cf.memtable.range_dels));
        let mut cursor = rdels.cursor();
        let mut new_bytes = 0usize;
        for (ukey, (seq, mv)) in latest {
            if cursor.max_covering_seqno(&ukey).is_some_and(|t| t >= seq) {
                continue;
            }
            if let MemValue::Value(v) = mv {
                new_bytes += ukey.len() + 8 + v.len();
                cf.memtable.entries.insert(
                    InternalKey::new(ukey, seq, ValueType::Value),
                    MemValue::Value(v),
                );
            }
        }
        cf.memtable_bytes = new_bytes;
        cf.rebuild_all_range_dels();
        Ok(())
    }

    /// Full compaction of `cf_name` into clean bottommost L1 SSTs, dropping tombstones and
    /// accounting BlobDB garbage. When `relocate_blobs` is true (or garbage >= 25% of live
    /// blob bytes, or any individual blob file >= 50% garbage), rewrites surviving blobs into
    /// fresh `.blob` files and unlinks obsolete files.
    ///
    /// Runs the heavy read/merge/blob-relocation/SST-write phase streamingly without holding
    /// the database state lock, allowing concurrent reads (and writes) throughout compaction.
    pub fn compact_cf(&self, cf_name: &str, relocate_blobs: bool) -> Result<()> {
        let _compact_guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());

        if self.memory {
            return self.compact_memory_cf_locked(cf_name);
        }

        if self.is_compaction_cancelled() {
            return Err(Self::compaction_cancelled_err());
        }

        self.flush_cf_without_l0_compact(cf_name)?;

        // 1. Brief read-lock snapshot of all SSTs, blob metadata, and normalized range tombstones.
        let plan = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            let cf = state.cf(cf_name)?;

            // Match RocksDB's BottommostLevelCompaction::Skip: when `relocate_blobs` is false,
            // if no L0 files need merging, there is at most one non-empty level with no range
            // tombstones, no overlapping L1 shards, and blob garbage is below threshold, skip.
            if !relocate_blobs {
                let l0_empty = cf.levels.first().is_none_or(|l| l.is_empty());
                let non_empty_levels = cf.levels.iter().filter(|l| !l.is_empty()).count();
                let live_blob = cf.live_blob_file_size();
                let garb_blob = cf.live_blob_file_garbage_size();
                let has_heavy_garbage_file = cf.blob_files.values().any(|b| {
                    b.garbage_blob_count > 0
                        && b.garbage_blob_count < b.total_blob_count
                        && b.garbage_blob_bytes.saturating_mul(2) >= b.total_blob_bytes
                });
                let needs_blob_gc =
                    (garb_blob > 0 && garb_blob >= live_blob.div_ceil(4)) || has_heavy_garbage_file;
                if l0_empty
                    && non_empty_levels <= 1
                    && !cf.l1_has_overlap
                    && !cf.has_any_range_dels()
                    && !needs_blob_gc
                {
                    return Ok(());
                }
            }

            let mut deleted_ssts: Vec<(u32, u64)> = Vec::new();
            let mut deleted_set: HashSet<u64> = HashSet::new();
            for (lvl_idx, lvl) in cf.levels.iter().enumerate() {
                for sst in lvl {
                    deleted_ssts.push((lvl_idx as u32, sst.meta.number));
                    deleted_set.insert(sst.meta.number);
                }
            }
            if deleted_ssts.is_empty() {
                return Ok(());
            }

            CompactionPlan {
                cf_id: cf.id,
                epoch: cf.next_epoch,
                levels_snap: cf.levels.clone(),
                deleted_ssts,
                deleted_set,
                unselected_l1_bounds: Vec::new(),
                blob_files_snap: cf.blob_files.clone(),
                sst_rdels: cf.sst_range_dels.clone(),
            }
        };

        self.execute_compaction_plan_locked(cf_name, plan, relocate_blobs)
    }

    /// Targeted range compaction of `cf_name` over inclusive key bounds `[start, end]`.
    ///
    /// When both `start` and `end` are `None`, delegates directly to [`Db::compact_cf`].
    /// Otherwise selects only SSTs overlapping `[start, end]` (plus any transitively overlapping
    /// SSTs/tombstones across levels so non-selected SSTs stay strictly disjoint), reclaims dead
    /// keys and blobs within the compacted range, and leaves unrelated SSTs and `.blob` files
    /// completely untouched.
    pub fn compact_range_cf(
        &self,
        cf_name: &str,
        start: Option<&[u8]>,
        end: Option<&[u8]>,
        relocate_blobs: bool,
    ) -> Result<()> {
        if start.is_none() && end.is_none() {
            return self.compact_cf(cf_name, relocate_blobs);
        }
        if let (Some(s), Some(e)) = (start, end)
            && s > e
        {
            return Ok(());
        }

        let _compact_guard = self.compact_lock.lock().unwrap_or_else(|e| e.into_inner());

        if self.memory {
            return self.compact_memory_cf_locked(cf_name);
        }

        if self.is_compaction_cancelled() {
            return Err(Self::compaction_cancelled_err());
        }

        self.flush_cf_if_overlaps_without_l0_compact(cf_name, start, end)?;

        let plan = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            let cf = state.cf(cf_name)?;

            let mut all_ssts: Vec<(usize, Arc<OpenedSst>)> = Vec::new();
            for (lvl_idx, lvl) in cf.levels.iter().enumerate() {
                for sst in lvl {
                    all_ssts.push((lvl_idx, Arc::clone(sst)));
                }
            }
            if all_ssts.is_empty() {
                return Ok(());
            }

            let mut selected = vec![false; all_ssts.len()];
            let mut frontier: Vec<usize> = Vec::new();
            for (idx, (_, sst)) in all_ssts.iter().enumerate() {
                let bounds_hit = sst_overlaps_key_range(&sst.meta, start, end);
                let rdel_hit = !bounds_hit
                    && sst
                        .reader
                        .range_dels
                        .iter()
                        .any(|rt| raw_rdel_overlaps_key_range(rt, start, end));
                if bounds_hit || rdel_hit {
                    selected[idx] = true;
                    frontier.push(idx);
                }
            }
            if frontier.is_empty() {
                return Ok(());
            }

            // Fixpoint expansion across all levels guarantees every selected SST is strictly
            // disjoint from every unselected SST (in both key bounds and range tombstones),
            // making the selected subset bottommost for every key it touches.
            while !frontier.is_empty() {
                let mut frontier_rdels = Vec::new();
                for &idx in &frontier {
                    frontier_rdels.extend(all_ssts[idx].1.reader.range_dels.iter().cloned());
                }
                let frag_frontier = FragmentedRangeTombstones::from_tombstones(frontier_rdels);
                let mut next_frontier = Vec::new();
                for (j, (_, cand)) in all_ssts.iter().enumerate() {
                    if selected[j] {
                        continue;
                    }
                    let rdel_hit = frag_frontier.overlaps_range(
                        cand.meta.smallest.user_key.as_slice(),
                        cand.meta.largest.user_key.as_slice(),
                        is_range_del_sentinel(&cand.meta.largest),
                    );
                    let bound_hit = frontier
                        .iter()
                        .any(|&f_idx| sst_bounds_overlap(&cand.meta, &all_ssts[f_idx].1.meta));
                    if rdel_hit || bound_hit {
                        selected[j] = true;
                        next_frontier.push(j);
                    }
                }
                frontier = next_frontier;
            }

            let mut selected_levels_snap: Vec<Vec<Arc<OpenedSst>>> =
                vec![Vec::new(); cf.levels.len()];
            let mut deleted_ssts: Vec<(u32, u64)> = Vec::new();
            let mut deleted_set: HashSet<u64> = HashSet::new();
            let mut unselected_l1_bounds: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            let mut raw_selected_rdels: Vec<RangeTombstone> = Vec::new();

            for (idx, (lvl_idx, sst)) in all_ssts.into_iter().enumerate() {
                if selected[idx] {
                    deleted_ssts.push((lvl_idx as u32, sst.meta.number));
                    deleted_set.insert(sst.meta.number);
                    raw_selected_rdels.extend(sst.reader.range_dels.iter().cloned());
                    selected_levels_snap[lvl_idx].push(sst);
                } else if lvl_idx == 1 {
                    unselected_l1_bounds.push((
                        sst.meta.smallest.user_key.clone(),
                        sst.meta.largest.user_key.clone(),
                    ));
                }
            }
            unselected_l1_bounds.sort_by(|a, b| a.0.cmp(&b.0));
            let selected_rdels = FragmentedRangeTombstones::from_tombstones(raw_selected_rdels);

            if !relocate_blobs {
                let selected_l0_empty = selected_levels_snap.first().is_none_or(Vec::is_empty);
                let selected_non_empty_levels = selected_levels_snap
                    .iter()
                    .filter(|l| !l.is_empty())
                    .count();
                let selected_l1_has_overlap = selected_levels_snap
                    .get(1)
                    .is_some_and(|l1| level_has_overlap(l1));
                let live_blob = cf.live_blob_file_size();
                let garb_blob = cf.live_blob_file_garbage_size();
                let has_heavy_garbage_file = cf.blob_files.values().any(|b| {
                    b.garbage_blob_count > 0
                        && b.garbage_blob_count < b.total_blob_count
                        && b.garbage_blob_bytes.saturating_mul(2) >= b.total_blob_bytes
                });
                let needs_blob_gc =
                    (garb_blob > 0 && garb_blob >= live_blob.div_ceil(4)) || has_heavy_garbage_file;
                if selected_l0_empty
                    && selected_non_empty_levels <= 1
                    && !selected_l1_has_overlap
                    && selected_rdels.is_empty()
                    && !needs_blob_gc
                {
                    return Ok(());
                }
            }

            CompactionPlan {
                cf_id: cf.id,
                epoch: cf.next_epoch,
                levels_snap: selected_levels_snap,
                deleted_ssts,
                deleted_set,
                unselected_l1_bounds,
                blob_files_snap: cf.blob_files.clone(),
                sst_rdels: selected_rdels,
            }
        };

        self.execute_compaction_plan_locked(cf_name, plan, relocate_blobs)
    }

    fn execute_compaction_plan_locked(
        &self,
        cf_name: &str,
        plan: CompactionPlan,
        relocate_blobs: bool,
    ) -> Result<()> {
        let CompactionPlan {
            cf_id,
            epoch,
            levels_snap,
            deleted_ssts,
            deleted_set,
            unselected_l1_bounds,
            blob_files_snap,
            sst_rdels,
        } = plan;

        // 2. Decide which blob files to relocate via a zero-value-retention streaming pass when
        //    `!relocate_blobs` and blob files exist.
        let mut relocate_set: HashSet<u64> = HashSet::new();
        if !relocate_blobs && !blob_files_snap.is_empty() {
            let dead_blobs = self.tally_dead_blobs_streaming(&levels_snap, &sst_rdels)?;
            let projected_live: u64 = blob_files_snap
                .values()
                .map(|b| {
                    let add_g = dead_blobs.get(&b.number).map_or(0, |x| x.0);
                    if b.garbage_blob_count + add_g < b.total_blob_count {
                        b.total_blob_bytes
                    } else {
                        0
                    }
                })
                .sum();
            let projected_garb: u64 = blob_files_snap
                .values()
                .map(|b| {
                    let (ag_c, ag_b) = dead_blobs.get(&b.number).copied().unwrap_or((0, 0));
                    if b.garbage_blob_count + ag_c < b.total_blob_count {
                        b.garbage_blob_bytes + ag_b
                    } else {
                        0
                    }
                })
                .sum();
            let global_gc =
                projected_live > 0 && projected_garb.saturating_mul(4) >= projected_live;
            for b in blob_files_snap.values() {
                let (ag_c, ag_b) = dead_blobs.get(&b.number).copied().unwrap_or((0, 0));
                let total_g_count = b.garbage_blob_count.saturating_add(ag_c);
                let total_g_bytes = b.garbage_blob_bytes.saturating_add(ag_b);
                if total_g_count == 0 || total_g_count >= b.total_blob_count {
                    continue;
                }
                if global_gc || total_g_bytes.saturating_mul(2) >= b.total_blob_bytes {
                    relocate_set.insert(b.number);
                }
            }
        }

        // 3. Streaming merge + optional blob relocation + bounded-RAM L1 shard writes
        //    (zero locks held on `state` or `write_lock`).
        let sync_on_flush = self.sync_on_flush.load(Ordering::Relaxed);
        let blob_file_size = self.blob_file_size.load(Ordering::Relaxed);
        let target_sst_bytes = self.target_sst_bytes.load(Ordering::Relaxed);
        let empty_rdels = FragmentedRangeTombstones::default();
        let mut shard_writer = StreamingL1ShardWriter::new(
            &self.dir,
            &self.next_file_number,
            sync_on_flush,
            target_sst_bytes,
            cf_id,
            cf_name,
            epoch,
            &empty_rdels,
            &unselected_l1_bounds,
        );

        let mut new_blob_writer: Option<BlobFileWriter> = None;
        let mut finished_new_blobs = Vec::new();
        let mut created_blob_paths: Vec<PathBuf> = Vec::new();
        let mut all_garbage: BTreeMap<u64, (u64, u64)> = BTreeMap::new();

        let stream_res: Result<()> = (|| {
            let runs = build_all_level_runs(&levels_snap);
            let mut iter = MergingSstIter::new(runs)?;
            let mut rdel_cursor = sst_rdels.cursor();
            let mut current_key: Option<Vec<u8>> = None;
            let mut current_tomb_seq: Option<u64> = None;
            let mut kept_newest = false;
            let mut steps = 0usize;

            while let Some((ik, raw)) = iter.next_entry()? {
                steps += 1;
                if steps.is_multiple_of(CANCEL_CHECK_INTERVAL) && self.is_compaction_cancelled() {
                    return Err(Self::compaction_cancelled_err());
                }
                if current_key.as_deref() != Some(ik.user_key.as_slice()) {
                    current_tomb_seq = rdel_cursor.max_covering_seqno(&ik.user_key);
                    current_key = Some(ik.user_key.clone());
                    kept_newest = false;
                }
                let covered = current_tomb_seq.is_some_and(|t| t >= ik.seqno);
                if !kept_newest && !covered {
                    kept_newest = true;
                    match ik.value_type {
                        ValueType::Value => {
                            shard_writer.push(ik, raw)?;
                        }
                        ValueType::BlobIndex => {
                            if let BlobIndex::Blob {
                                file_number,
                                offset,
                                size,
                                compression,
                            } = BlobIndex::decode(&raw)?
                            {
                                if relocate_blobs || relocate_set.contains(&file_number) {
                                    let val = self.read_blob_cached(
                                        &ik.user_key,
                                        file_number,
                                        offset,
                                        size,
                                        compression,
                                    )?;
                                    if let Some(bw) = new_blob_writer.as_ref()
                                        && bw.current_bytes() >= blob_file_size
                                    {
                                        let stats = new_blob_writer
                                            .take()
                                            .unwrap()
                                            .finish_with_sync(sync_on_flush)?;
                                        finished_new_blobs.push(stats);
                                    }
                                    if new_blob_writer.is_none() {
                                        let new_blob_num = self.alloc_file_number();
                                        let bw =
                                            BlobFileWriter::create(&self.dir, new_blob_num, cf_id)?;
                                        created_blob_paths
                                            .push(self.dir.join(format!("{new_blob_num:06}.blob")));
                                        new_blob_writer = Some(bw);
                                    }
                                    let bw = new_blob_writer.as_mut().unwrap();
                                    let bnum = bw.file_number();
                                    let (new_off, new_sz) = bw.add_blob(&ik.user_key, &val)?;
                                    let new_idx = blob::encode_blob_index(
                                        bnum,
                                        new_off,
                                        new_sz,
                                        CompressionType::None,
                                    );
                                    let rec_bytes =
                                        BLOB_RECORD_HEADER_SIZE + ik.user_key.len() as u64 + size;
                                    let e = all_garbage.entry(file_number).or_insert((0, 0));
                                    e.0 += 1;
                                    e.1 += rec_bytes;
                                    shard_writer.push(ik, new_idx)?;
                                } else {
                                    shard_writer.push(ik, raw)?;
                                }
                            } else {
                                shard_writer.push(ik, raw)?;
                            }
                        }
                        ValueType::Deletion | ValueType::SingleDeletion => {}
                        _ => {}
                    }
                } else if ik.value_type == ValueType::BlobIndex
                    && let Ok(BlobIndex::Blob {
                        file_number, size, ..
                    }) = BlobIndex::decode(&raw)
                {
                    let rec_bytes = BLOB_RECORD_HEADER_SIZE + ik.user_key.len() as u64 + size;
                    let e = all_garbage.entry(file_number).or_insert((0, 0));
                    e.0 += 1;
                    e.1 += rec_bytes;
                }
            }

            if let Some(bw) = new_blob_writer.take() {
                let stats = bw.finish_with_sync(sync_on_flush)?;
                finished_new_blobs.push(stats);
            }
            Ok(())
        })();

        if let Err(err) = stream_res {
            drop(new_blob_writer);
            if is_cancelled_err(&err) {
                shard_writer.cleanup_uncommitted();
                cleanup_paths(&created_blob_paths);
                return Err(err);
            }
            return self.poison_on_err(Err(err));
        }

        let (new_sst_metas, created_sst_paths) = match shard_writer.finish() {
            Ok(done) => done,
            Err(err) => return self.poison_on_err(Err(err)),
        };

        if self.is_compaction_cancelled() {
            cleanup_paths(&created_sst_paths);
            cleanup_paths(&created_blob_paths);
            return Err(Self::compaction_cancelled_err());
        }

        if sync_on_flush && (!finished_new_blobs.is_empty() || !new_sst_metas.is_empty()) {
            self.poison_on_err(manifest_writer::sync_dir(&self.dir))?;
        }

        // Open new SSTs before publishing their MANIFEST edit (still outside locks).
        let mut new_opened = Vec::with_capacity(new_sst_metas.len());
        for meta in &new_sst_metas {
            let reader = Arc::new(SstReader::open(
                &self.dir.join(format!("{:06}.sst", meta.number)),
            )?);
            new_opened.push(Arc::new(OpenedSst {
                meta: meta.clone(),
                reader,
            }));
        }

        // 4. Brief atomic commit under write_lock + state.write().
        let dead_blob_files: Vec<u64> = {
            let _write_guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            state.check_writable(self.read_only)?;
            if self.is_compaction_cancelled() {
                drop(state);
                drop(_write_guard);
                cleanup_paths(&created_sst_paths);
                cleanup_paths(&created_blob_paths);
                return Err(Self::compaction_cancelled_err());
            }

            let mut edit = VersionEditBuilder {
                column_family: cf_id,
                next_file_number: Some(self.next_file_number.load(Ordering::SeqCst)),
                last_sequence: Some(state.last_sequence),
                deleted_files: deleted_ssts.clone(),
                new_files: new_sst_metas,
                ..Default::default()
            };
            for bs in &finished_new_blobs {
                edit.blob_additions.push((
                    bs.file_number,
                    bs.total_blob_count,
                    bs.total_blob_bytes,
                ));
            }
            for (&bnum, &(gc, gb)) in &all_garbage {
                edit.blob_garbages.push((bnum, gc, gb));
            }
            if let Err(err) = manifest_writer::append_edits_with_sync(
                &self.dir,
                &self.manifest_name,
                &[edit],
                sync_on_flush,
            ) {
                state.poison_writes(&err);
                return Err(err);
            }

            let cf = state.cfs.get_mut(cf_name).unwrap();
            // Remove ONLY the exact snapshotted SSTs so any L0 SST flushed concurrently survives.
            for lvl in &mut cf.levels {
                lvl.retain(|s| !deleted_set.contains(&s.meta.number));
            }
            if cf.levels.len() < 2 {
                cf.levels.resize_with(2, Vec::new);
            }
            cf.levels[1].extend(new_opened);
            cf.levels[1].sort_by(|a, b| a.meta.smallest.user_key.cmp(&b.meta.smallest.user_key));
            cf.refresh_l1_overlap();
            cf.next_epoch += 1;
            for bs in finished_new_blobs {
                cf.blob_files.insert(
                    bs.file_number,
                    BlobFileMeta {
                        number: bs.file_number,
                        total_blob_count: bs.total_blob_count,
                        total_blob_bytes: bs.total_blob_bytes,
                        garbage_blob_count: 0,
                        garbage_blob_bytes: 0,
                    },
                );
            }
            for (&bnum, &(gc, gb)) in &all_garbage {
                if let Some(meta) = cf.blob_files.get_mut(&bnum) {
                    meta.garbage_blob_count = meta.garbage_blob_count.saturating_add(gc);
                    meta.garbage_blob_bytes = meta.garbage_blob_bytes.saturating_add(gb);
                }
            }
            let unreferenced: Vec<u64> = cf
                .blob_files
                .iter()
                .filter(|(_, m)| {
                    m.garbage_blob_count >= m.total_blob_count && m.total_blob_count > 0
                })
                .map(|(bnum, _)| *bnum)
                .collect();
            for bnum in &unreferenced {
                cf.blob_files.remove(bnum);
            }
            cf.rebuild_sst_range_dels();

            if !unreferenced.is_empty() {
                let mut cache = self.blob_readers.lock().unwrap_or_else(|e| e.into_inner());
                for bnum in &unreferenced {
                    cache.remove(bnum);
                }
            }
            unreferenced
        };

        // 5. Unlink obsolete SST and blob files strictly after durable MANIFEST commit and
        //    after the `state` write lock has drained all readers that saw the old version.
        for (_, sst_num) in deleted_ssts {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{sst_num:06}.sst")), IoTarget::Sst);
        }
        for bnum in &dead_blob_files {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{bnum:06}.blob")), IoTarget::Blob);
        }

        Ok(())
    }

    fn tally_dead_blobs_streaming(
        &self,
        levels_snap: &[Vec<Arc<OpenedSst>>],
        sst_rdels: &FragmentedRangeTombstones,
    ) -> Result<BTreeMap<u64, (u64, u64)>> {
        let runs = build_all_level_runs(levels_snap);
        let mut iter = MergingSstIter::new(runs)?;
        let mut rdel_cursor = sst_rdels.cursor();
        let mut dead_blobs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        let mut current_key: Option<Vec<u8>> = None;
        let mut current_tomb_seq: Option<u64> = None;
        let mut kept_newest = false;
        let mut steps = 0usize;

        while let Some((ik, raw)) = iter.next_entry()? {
            steps += 1;
            if steps.is_multiple_of(CANCEL_CHECK_INTERVAL) && self.is_compaction_cancelled() {
                return Err(Self::compaction_cancelled_err());
            }
            if current_key.as_deref() != Some(ik.user_key.as_slice()) {
                current_tomb_seq = rdel_cursor.max_covering_seqno(&ik.user_key);
                current_key = Some(ik.user_key.clone());
                kept_newest = false;
            }
            let covered = current_tomb_seq.is_some_and(|t| t >= ik.seqno);
            if !kept_newest && !covered {
                kept_newest = true;
            } else if ik.value_type == ValueType::BlobIndex
                && let Ok(BlobIndex::Blob {
                    file_number, size, ..
                }) = BlobIndex::decode(&raw)
            {
                let rec_bytes = BLOB_RECORD_HEADER_SIZE + ik.user_key.len() as u64 + size;
                let e = dead_blobs.entry(file_number).or_insert((0, 0));
                e.0 += 1;
                e.1 += rec_bytes;
            }
        }
        Ok(dead_blobs)
    }

    pub fn get_cf(&self, cf_name: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        self.get_cf_with_state(&state, cf_name, key)
    }

    fn get_cf_with_state(
        &self,
        state: &DbState,
        cf_name: &str,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let cf = state.cf(cf_name)?;
        let tomb_seq = cf.max_covering_seqno(key);

        let mut best: Option<(u64, ValueType, Vec<u8>)> = None;

        // 1. Memtable.
        let search = InternalKey::new(
            key.to_vec(),
            crate::keys::MAX_SEQUENCE_NUMBER,
            ValueType::Unknown,
        );
        if let Some((ik, mv)) = cf.memtable.entries.range(search..).next()
            && ik.user_key.as_slice() == key
        {
            best = Some(match mv {
                MemValue::Value(v) => (ik.seqno, ValueType::Value, v.clone()),
                MemValue::Deletion => (ik.seqno, ValueType::Deletion, Vec::new()),
            });
        }

        // 2. L0 (overlapping).
        if let Some(l0) = cf.levels.first() {
            for sst in l0 {
                if key < sst.meta.smallest.user_key.as_slice()
                    || key > sst.meta.largest.user_key.as_slice()
                {
                    continue;
                }
                if let Some(hit) = sst.reader.get(key)?
                    && best.as_ref().is_none_or(|b| hit.0 > b.0)
                {
                    best = Some(hit);
                }
            }
        }

        // 3. L1..L6 (non-overlapping, tolerating range-del sentinel boundary equality and
        //    pre-heal overlapping legacy L1 files).
        for (idx, lvl) in cf.levels.iter().enumerate().skip(1) {
            if idx == 1 && cf.l1_has_overlap {
                for sst in lvl {
                    if key < sst.meta.smallest.user_key.as_slice()
                        || key > sst.meta.largest.user_key.as_slice()
                    {
                        continue;
                    }
                    if let Some(hit) = sst.reader.get(key)?
                        && best.as_ref().is_none_or(|b| hit.0 > b.0)
                    {
                        best = Some(hit);
                    }
                }
            } else {
                let mut pos = lvl.partition_point(|s| s.meta.largest.user_key.as_slice() < key);
                while let Some(sst) = lvl.get(pos) {
                    if key < sst.meta.smallest.user_key.as_slice() {
                        break;
                    }
                    if let Some(hit) = sst.reader.get(key)?
                        && best.as_ref().is_none_or(|b| hit.0 > b.0)
                    {
                        best = Some(hit);
                    }
                    pos += 1;
                }
            }
        }

        let Some((seq, vtype, raw)) = best else {
            return Ok(None);
        };
        if tomb_seq.is_some_and(|t| t >= seq) {
            return Ok(None);
        }
        self.resolve_value(key, vtype, raw)
    }

    pub fn multi_get_cf(&self, cf_name: &str, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(keys.len());
        for &k in keys {
            out.push(self.get_cf_with_state(&state, cf_name, k)?);
        }
        Ok(out)
    }

    pub fn scan_cf(
        &self,
        cf_name: &str,
        lower: Option<&[u8]>,
        upper: Option<&[u8]>,
        direction: ScanDirection,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let cf = state.cf(cf_name)?;
        let mut merged: BTreeMap<Vec<u8>, (u64, ValueType, Vec<u8>)> = BTreeMap::new();

        // Versions of one key sort newest first, so this seeks to the newest version of `lower`.
        let from = lower.map_or(Bound::Unbounded, |lo| {
            Bound::Included(InternalKey::new(
                lo.to_vec(),
                crate::keys::MAX_SEQUENCE_NUMBER,
                ValueType::Unknown,
            ))
        });
        // The end is tested per row: `BTreeMap::range` panics when `lower` is above `upper`.
        for (ik, mv) in cf.memtable.entries.range((from, Bound::Unbounded)) {
            #[cfg(test)]
            SCANNED_ROWS.with(|rows| rows.set(rows.get() + 1));
            if upper.is_some_and(|hi| ik.user_key.as_slice() >= hi) {
                break;
            }
            let (vt, val) = match mv {
                MemValue::Value(v) => (ValueType::Value, v.clone()),
                MemValue::Deletion => (ValueType::Deletion, Vec::new()),
            };
            insert_if_newer(&mut merged, ik.user_key.clone(), ik.seqno, vt, val);
        }

        for lvl in &cf.levels {
            for sst in lvl {
                if let Some(lo) = lower
                    && sst.meta.largest.user_key.as_slice() < lo
                {
                    continue;
                }
                if let Some(hi) = upper
                    && sst.meta.smallest.user_key.as_slice() >= hi
                {
                    continue;
                }
                for entry in sst.reader.scan_range(lower, upper)? {
                    let parsed = ParsedInternalKey::parse(&entry.internal_key)?;
                    insert_if_newer(
                        &mut merged,
                        parsed.user_key.to_vec(),
                        parsed.seqno,
                        parsed.value_type,
                        entry.value,
                    );
                }
            }
        }

        let mut sst_cur = cf.sst_range_dels.cursor();
        let mut mem_cur = cf.memtable_range_dels.cursor();
        let mut out = Vec::new();
        for (k, (seq, vtype, raw)) in merged {
            let tomb_seq = sst_cur
                .max_covering_seqno(&k)
                .max(mem_cur.max_covering_seqno(&k));
            if tomb_seq.is_some_and(|t| t >= seq) {
                continue;
            }
            if let Some(resolved) = self.resolve_value(&k, vtype, raw)? {
                out.push((k, resolved));
            }
        }
        if direction == ScanDirection::Reverse {
            out.reverse();
        }
        Ok(out)
    }

    fn resolve_value(
        &self,
        user_key: &[u8],
        vtype: ValueType,
        raw: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        match vtype {
            ValueType::Value => Ok(Some(raw)),
            ValueType::Deletion | ValueType::SingleDeletion => Ok(None),
            ValueType::BlobIndex => match BlobIndex::decode(&raw)? {
                BlobIndex::InlinedTtl { value, .. } => Ok(Some(value)),
                BlobIndex::Blob {
                    file_number,
                    offset,
                    size,
                    compression,
                } => Ok(Some(self.read_blob_cached(
                    user_key,
                    file_number,
                    offset,
                    size,
                    compression,
                )?)),
            },
            other => Err(Error::Unsupported(format!(
                "unsupported value type {other:?}"
            ))),
        }
    }

    fn read_blob_cached(
        &self,
        user_key: &[u8],
        file_number: u64,
        offset: u64,
        size: u64,
        compression: CompressionType,
    ) -> Result<Vec<u8>> {
        let reader = {
            let mut cache = self.blob_readers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(r) = cache.get(&file_number) {
                Arc::clone(r)
            } else {
                if cache.len() >= 32 {
                    cache.clear();
                }
                let r = Arc::new(BlobFileReader::open(&self.dir, file_number)?);
                cache.insert(file_number, Arc::clone(&r));
                r
            }
        };
        reader.read_value(user_key, offset, size, compression)
    }
}

/// Streams a sorted sequence of strictly non-overlapping SSTs holding at most one data block in RAM.
struct LevelIter {
    ssts: Vec<Arc<SstReader>>,
    next_sst: usize,
    current: Option<SstIter>,
}

impl LevelIter {
    fn new(ssts: Vec<Arc<SstReader>>) -> Self {
        Self {
            ssts,
            next_sst: 0,
            current: None,
        }
    }

    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        loop {
            if let Some(iter) = self.current.as_mut() {
                if let Some(entry) = iter.next_entry()? {
                    return Ok(Some(entry));
                }
                self.current = None;
            }
            if self.next_sst >= self.ssts.len() {
                return Ok(None);
            }
            let reader = Arc::clone(&self.ssts[self.next_sst]);
            self.next_sst += 1;
            self.current = Some(reader.iter_owned());
        }
    }
}

enum RunIter {
    Single(SstIter),
    Level(LevelIter),
}

impl RunIter {
    fn next_entry(&mut self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        match self {
            Self::Single(it) => it.next_entry(),
            Self::Level(it) => it.next_entry(),
        }
    }
}

fn push_level_runs(lvl: &[Arc<OpenedSst>], runs: &mut Vec<RunIter>) {
    if lvl.is_empty() {
        return;
    }
    if level_is_strictly_disjoint(lvl) {
        let readers = lvl.iter().map(|s| Arc::clone(&s.reader)).collect();
        runs.push(RunIter::Level(LevelIter::new(readers)));
    } else {
        for sst in lvl {
            runs.push(RunIter::Single(Arc::clone(&sst.reader).iter_owned()));
        }
    }
}

fn build_all_level_runs(levels: &[Vec<Arc<OpenedSst>>]) -> Vec<RunIter> {
    let mut runs = Vec::new();
    for (lvl_idx, lvl) in levels.iter().enumerate() {
        if lvl.is_empty() {
            continue;
        }
        if lvl_idx == 0 {
            for sst in lvl {
                runs.push(RunIter::Single(Arc::clone(&sst.reader).iter_owned()));
            }
        } else {
            push_level_runs(lvl, &mut runs);
        }
    }
    runs
}

struct HeapItem {
    key: InternalKey,
    run_idx: usize,
    value: Vec<u8>,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.run_idx == other.run_idx
    }
}

impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key
            .cmp(&other.key)
            .then_with(|| self.run_idx.cmp(&other.run_idx))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// K-way streaming merge iterator yielding `(InternalKey, Vec<u8>)` in ascending `InternalKey`
/// order (`user_key ASC, seqno DESC`) with `O(runs * block_size)` RAM.
struct MergingSstIter {
    runs: Vec<RunIter>,
    heap: BinaryHeap<Reverse<HeapItem>>,
}

impl MergingSstIter {
    fn new(mut runs: Vec<RunIter>) -> Result<Self> {
        let mut heap = BinaryHeap::with_capacity(runs.len());
        for (idx, run) in runs.iter_mut().enumerate() {
            if let Some((raw_key, value)) = run.next_entry()? {
                let key = InternalKey::from_encoded(&raw_key)?;
                heap.push(Reverse(HeapItem {
                    key,
                    run_idx: idx,
                    value,
                }));
            }
        }
        Ok(Self { runs, heap })
    }

    fn next_entry(&mut self) -> Result<Option<(InternalKey, Vec<u8>)>> {
        let Some(Reverse(item)) = self.heap.pop() else {
            return Ok(None);
        };
        if let Some((raw_key, value)) = self.runs[item.run_idx].next_entry()? {
            let key = InternalKey::from_encoded(&raw_key)?;
            self.heap.push(Reverse(HeapItem {
                key,
                run_idx: item.run_idx,
                value,
            }));
        }
        Ok(Some((item.key, item.value)))
    }
}

/// Streams sorted unique-user-key entries into size-bounded, non-overlapping L1 SST shards,
/// clipping normalized range tombstones strictly to each shard's partition and splitting cleanly
/// around any unselected L1 SST ranges.
struct StreamingL1ShardWriter<'a> {
    dir: &'a Path,
    next_file_number: &'a AtomicU64,
    sync_on_flush: bool,
    target_sst_bytes: usize,
    cf_id: u32,
    cf_name: &'a str,
    epoch: u64,
    range_dels: &'a FragmentedRangeTombstones,
    unselected_l1: &'a [(Vec<u8>, Vec<u8>)],
    barrier_idx: usize,
    part_lo: Option<Vec<u8>>,
    buf: Vec<(InternalKey, Vec<u8>)>,
    buf_bytes: usize,
    metas: Vec<SstFileMeta>,
    created_files: Vec<PathBuf>,
}

impl<'a> StreamingL1ShardWriter<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        dir: &'a Path,
        next_file_number: &'a AtomicU64,
        sync_on_flush: bool,
        target_sst_bytes: usize,
        cf_id: u32,
        cf_name: &'a str,
        epoch: u64,
        range_dels: &'a FragmentedRangeTombstones,
        unselected_l1: &'a [(Vec<u8>, Vec<u8>)],
    ) -> Self {
        Self {
            dir,
            next_file_number,
            sync_on_flush,
            target_sst_bytes,
            cf_id,
            cf_name,
            epoch,
            range_dels,
            unselected_l1,
            barrier_idx: 0,
            part_lo: None,
            buf: Vec::new(),
            buf_bytes: 0,
            metas: Vec::new(),
            created_files: Vec::new(),
        }
    }

    fn push(&mut self, ik: InternalKey, val: Vec<u8>) -> Result<()> {
        while let Some((u_lo, u_hi)) = self.unselected_l1.get(self.barrier_idx) {
            if u_lo.as_slice() >= ik.user_key.as_slice() {
                break;
            }
            let shard_rdels = self
                .range_dels
                .clip_to_range(self.part_lo.as_deref(), Some(u_lo.as_slice()));
            if !self.buf.is_empty() || !shard_rdels.is_empty() {
                self.emit_buf(&shard_rdels)?;
            }
            self.part_lo = Some(u_hi.clone());
            self.barrier_idx += 1;
        }

        if !self.buf.is_empty()
            && self.buf_bytes >= self.target_sst_bytes
            && self
                .buf
                .last()
                .is_some_and(|(prev, _)| prev.user_key != ik.user_key)
        {
            let split_key = ik.user_key.as_slice();
            let shard_rdels = self
                .range_dels
                .clip_to_range(self.part_lo.as_deref(), Some(split_key));
            self.emit_buf(&shard_rdels)?;
            self.part_lo = Some(split_key.to_vec());
        }

        self.buf_bytes += ik.user_key.len() + 8 + val.len();
        self.buf.push((ik, val));
        Ok(())
    }

    fn finish(mut self) -> Result<(Vec<SstFileMeta>, Vec<PathBuf>)> {
        while let Some((u_lo, u_hi)) = self.unselected_l1.get(self.barrier_idx) {
            let shard_rdels = self
                .range_dels
                .clip_to_range(self.part_lo.as_deref(), Some(u_lo.as_slice()));
            if !self.buf.is_empty() || !shard_rdels.is_empty() {
                self.emit_buf(&shard_rdels)?;
            }
            self.part_lo = Some(u_hi.clone());
            self.barrier_idx += 1;
        }

        let shard_rdels = self.range_dels.clip_to_range(self.part_lo.as_deref(), None);
        if !self.buf.is_empty() || !shard_rdels.is_empty() {
            self.emit_buf(&shard_rdels)?;
        }
        Ok((self.metas, self.created_files))
    }

    fn emit_buf(&mut self, shard_rdels: &[RangeTombstone]) -> Result<()> {
        let mut oldest_blob = u64::MAX;
        for (ik, raw) in &self.buf {
            if ik.value_type == ValueType::BlobIndex
                && let Ok(BlobIndex::Blob { file_number, .. }) = BlobIndex::decode(raw)
            {
                oldest_blob = oldest_blob.min(file_number);
            }
        }
        let oldest_blob = if oldest_blob == u64::MAX {
            0
        } else {
            oldest_blob
        };

        let sst_num = self.next_file_number.fetch_add(1, Ordering::SeqCst);
        self.created_files
            .push(self.dir.join(format!("{sst_num:06}.sst")));
        let built = sst_writer::write_sst_with_sync(
            self.dir,
            sst_num,
            self.cf_id,
            self.cf_name,
            &self.buf,
            shard_rdels,
            oldest_blob,
            self.sync_on_flush,
        )?;
        self.metas.push(SstFileMeta {
            number: built.file_number,
            level: 1,
            file_size: built.file_size,
            smallest: built.smallest,
            largest: built.largest,
            smallest_seqno: built.smallest_seqno,
            largest_seqno: built.largest_seqno,
            oldest_blob_file_number: built.oldest_blob_file_number,
            epoch_number: self.epoch,
        });
        self.buf.clear();
        self.buf_bytes = 0;
        Ok(())
    }

    fn cleanup_uncommitted(&self) {
        cleanup_paths(&self.created_files);
    }
}

fn cleanup_paths(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

fn is_cancelled_err(err: &Error) -> bool {
    matches!(err, Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::Interrupted)
}

struct FlushedMemtable {
    sst_meta: SstFileMeta,
    finished_blobs: Vec<blob::BlobFileStats>,
}

#[allow(clippy::too_many_arguments)]
fn write_memtable_files(
    dir: &Path,
    next_file_number: &mut u64,
    blob_file_size: u64,
    sync: bool,
    cf_id: u32,
    cf_name: &str,
    epoch: u64,
    mem_entries: Vec<(InternalKey, MemValue)>,
    mem_rdels: &[RangeTombstone],
) -> Result<FlushedMemtable> {
    let atomic = AtomicU64::new(*next_file_number);
    let res = write_memtable_files_atomic(
        dir,
        &atomic,
        blob_file_size,
        sync,
        cf_id,
        cf_name,
        epoch,
        mem_entries,
        mem_rdels,
    );
    *next_file_number = atomic.load(Ordering::SeqCst);
    res
}

#[allow(clippy::too_many_arguments)]
fn write_memtable_files_atomic(
    dir: &Path,
    next_file_number: &AtomicU64,
    blob_file_size: u64,
    sync: bool,
    cf_id: u32,
    cf_name: &str,
    epoch: u64,
    mem_entries: Vec<(InternalKey, MemValue)>,
    mem_rdels: &[RangeTombstone],
) -> Result<FlushedMemtable> {
    let mut blob_writer: Option<BlobFileWriter> = None;
    let mut finished_blobs = Vec::new();
    let mut sst_entries: Vec<(InternalKey, Vec<u8>)> = Vec::with_capacity(mem_entries.len());

    for (ik, mv) in mem_entries {
        match mv {
            MemValue::Deletion => {
                sst_entries.push((ik, Vec::new()));
            }
            MemValue::Value(val) => {
                if val.len() >= MIN_BLOB_SIZE {
                    if let Some(bw) = blob_writer.as_ref()
                        && bw.current_bytes() >= blob_file_size
                    {
                        let stats = blob_writer.take().unwrap().finish_with_sync(sync)?;
                        finished_blobs.push(stats);
                    }
                    if blob_writer.is_none() {
                        let blob_file_num = next_file_number.fetch_add(1, Ordering::SeqCst);
                        let bw = BlobFileWriter::create(dir, blob_file_num, cf_id)?;
                        blob_writer = Some(bw);
                    }
                    let bw = blob_writer.as_mut().unwrap();
                    let bnum = bw.file_number();
                    let (val_off, val_sz) = bw.add_blob(&ik.user_key, &val)?;
                    let idx_val =
                        blob::encode_blob_index(bnum, val_off, val_sz, CompressionType::None);
                    sst_entries.push((
                        InternalKey::new(ik.user_key, ik.seqno, ValueType::BlobIndex),
                        idx_val,
                    ));
                } else {
                    sst_entries.push((ik, val));
                }
            }
        }
    }

    if let Some(bw) = blob_writer {
        finished_blobs.push(bw.finish_with_sync(sync)?);
    }
    let oldest_blob = finished_blobs
        .iter()
        .map(|s| s.file_number)
        .min()
        .unwrap_or(0);

    let sst_num = next_file_number.fetch_add(1, Ordering::SeqCst);
    let built = sst_writer::write_sst_with_sync(
        dir,
        sst_num,
        cf_id,
        cf_name,
        &sst_entries,
        mem_rdels,
        oldest_blob,
        sync,
    )?;

    Ok(FlushedMemtable {
        sst_meta: SstFileMeta {
            number: built.file_number,
            level: 0,
            file_size: built.file_size,
            smallest: built.smallest,
            largest: built.largest,
            smallest_seqno: built.smallest_seqno,
            largest_seqno: built.largest_seqno,
            oldest_blob_file_number: built.oldest_blob_file_number,
            epoch_number: epoch,
        },
        finished_blobs,
    })
}

fn cleanup_orphan_files(
    dir: &Path,
    cfs: &BTreeMap<String, ColumnFamilyEngine>,
    active_wal_number: u64,
) {
    let mut live_ssts: HashSet<u64> = HashSet::new();
    let mut live_blobs: HashSet<u64> = HashSet::new();
    let mut min_cf_log = u64::MAX;

    for cf in cfs.values() {
        min_cf_log = min_cf_log.min(cf.log_number);
        for lvl in &cf.levels {
            for sst in lvl {
                live_ssts.insert(sst.meta.number);
            }
        }
        for &bnum in cf.blob_files.keys() {
            live_blobs.insert(bnum);
        }
    }
    if min_cf_log == u64::MAX {
        min_cf_log = 0;
    }

    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if s == "CURRENT.tmp" {
            let _ = fs_ops::remove_file(&entry.path(), IoTarget::CurrentTmp);
        } else if let Some(stem) = s.strip_suffix(".sst")
            && let Ok(num) = stem.parse::<u64>()
            && !live_ssts.contains(&num)
        {
            let _ = fs_ops::remove_file(&entry.path(), IoTarget::Sst);
        } else if let Some(stem) = s.strip_suffix(".blob")
            && let Ok(num) = stem.parse::<u64>()
            && !live_blobs.contains(&num)
        {
            let _ = fs_ops::remove_file(&entry.path(), IoTarget::Blob);
        } else if let Some(stem) = s.strip_suffix(".log")
            && let Ok(num) = stem.parse::<u64>()
            && num < min_cf_log
            && num != active_wal_number
        {
            let _ = fs_ops::remove_file(&entry.path(), IoTarget::Wal);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Memtable rows that `scan_cf` visited on this thread.
    static SCANNED_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn insert_if_newer(
    map: &mut BTreeMap<Vec<u8>, (u64, ValueType, Vec<u8>)>,
    key: Vec<u8>,
    seqno: u64,
    vtype: ValueType,
    val: Vec<u8>,
) {
    match map.get_mut(&key) {
        Some(existing) if existing.0 >= seqno => {}
        Some(existing) => *existing = (seqno, vtype, val),
        None => {
            map.insert(key, (seqno, vtype, val));
        }
    }
}

/// Exclusive database `LOCK` handle compatible with C++ RocksDB's `PosixEnv::LockFile`.
///
/// On Unix, RocksDB acquires POSIX `fcntl(F_SETLK)` write locks rather than `flock(2)`,
/// which are separate lock tables on Linux/Android. Because POSIX `fcntl` locks are
/// per-process and released whenever *any* fd to the same inode is closed, we also track
/// held `(dev, ino)` pairs in-process and reject duplicate opens via `stat(2)` *before*
/// opening a second fd.
#[cfg(unix)]
struct LockGuard {
    key: (u64, u64),
    file: Option<File>,
}

#[cfg(unix)]
static HELD_LOCKS: std::sync::LazyLock<Mutex<HashSet<(u64, u64)>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashSet::new()));

#[cfg(unix)]
impl LockGuard {
    fn acquire(path: &Path) -> Result<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;

        let mut held = HELD_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(meta) = std::fs::metadata(path) {
            let key = (meta.dev(), meta.ino());
            if held.contains(&key) {
                return Err(Error::Io(std::io::Error::new(
                    std::io::ErrorKind::WouldBlock,
                    "LOCK is already held by another handle in this process",
                )));
            }
        }

        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        let meta = file.metadata()?;
        let key = (meta.dev(), meta.ino());
        if held.contains(&key) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "LOCK is already held by another handle in this process",
            )));
        }

        // SAFETY: `libc::flock` is a plain C struct; zeroing initializes any platform-specific fields.
        let mut fl: libc::flock = unsafe { std::mem::zeroed() };
        fl.l_type = libc::F_WRLCK as _;
        fl.l_whence = libc::SEEK_SET as _;
        fl.l_start = 0;
        fl.l_len = 0;

        loop {
            // SAFETY: `file` owns a valid open fd and `fl` is a valid `libc::flock`.
            let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EACCES) | Some(libc::EAGAIN) => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "LOCK is already held by another process",
                    )));
                }
                _ => return Err(Error::Io(err)),
            }
        }

        held.insert(key);
        Ok(Self {
            key,
            file: Some(file),
        })
    }
}

#[cfg(unix)]
impl Drop for LockGuard {
    fn drop(&mut self) {
        let mut held = HELD_LOCKS.lock().unwrap_or_else(|e| e.into_inner());
        drop(self.file.take());
        held.remove(&self.key);
    }
}

#[cfg(not(unix))]
struct LockGuard {
    _file: File,
}

#[cfg(not(unix))]
impl LockGuard {
    fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "LOCK is already held by another process",
            ))),
            Err(std::fs::TryLockError::Error(err)) => Err(Error::Io(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    /// Every pair of bounds, in both directions, on random writes, deletes, range deletes and
    /// flushes. The keys are prefixes of each other, so many sit right at an edge of a range.
    #[test]
    fn a_bounded_scan_returns_the_rows_of_a_full_scan_inside_its_bounds() {
        let mut keys: Vec<Vec<u8>> = vec![Vec::new()];
        for len in 1..=3u32 {
            for n in 0..3usize.pow(len) {
                let digit = |at: u32| [0x00, b'a', 0xff][n / 3usize.pow(at) % 3];
                keys.push((0..len).map(digit).collect());
            }
        }
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 33) as usize % below
        };
        let (mut repeated, mut in_both) = (0, 0);
        for round in 0..12 {
            let dir = tempfile::tempdir().expect("tempdir");
            let db = Db::open_rw(dir.path(), &["default"]).expect("open");
            let cf_id = db.cf_id("default").expect("cf_id");
            let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            for step in 0..160 {
                let key = &keys[1 + random(keys.len() - 1)];
                let mut batch = WriteBatch::default();
                match random(20) {
                    0 => db.flush_cf("default").expect("flush"),
                    1 => {
                        let other = &keys[1 + random(keys.len() - 1)];
                        let (start, end) = (key.min(other), key.max(other));
                        if start < end {
                            batch.delete_range_cf(cf_id, start, end);
                            model.retain(|k, _| k < start || k >= end);
                        }
                    }
                    2..=6 => {
                        batch.delete_cf(cf_id, key);
                        model.remove(key);
                    }
                    _ => {
                        let value = format!("{round}/{step}").into_bytes();
                        batch.put_cf(cf_id, key, &value);
                        model.insert(key.clone(), value);
                    }
                }
                if !batch.is_empty() {
                    db.write_batch(&batch, false).expect("write");
                }
            }
            {
                let state = db.state.read().expect("state");
                let cf = state.cf("default").expect("cf");
                let rows: Vec<&Vec<u8>> = cf.memtable.entries.keys().map(|k| &k.user_key).collect();
                repeated += rows.windows(2).filter(|pair| pair[0] == pair[1]).count();
                for sst in cf.levels.iter().flatten() {
                    for entry in sst.reader.scan_range(None, None).expect("sst rows") {
                        let on_disk = ParsedInternalKey::parse(&entry.internal_key).expect("key");
                        in_both += rows.iter().filter(|k| **k == on_disk.user_key).count();
                    }
                }
            }

            let full = db
                .scan_cf("default", None, None, ScanDirection::Forward)
                .expect("full scan");
            assert_eq!(full, model.into_iter().collect::<Vec<_>>());
            let bounds: Vec<Option<&[u8]>> = std::iter::once(None)
                .chain(keys.iter().map(|key| Some(key.as_slice())))
                .collect();
            for &lower in &bounds {
                for &upper in &bounds {
                    let mut want: Vec<_> = full
                        .iter()
                        .filter(|(k, _)| lower.is_none_or(|lo| k.as_slice() >= lo))
                        .filter(|(k, _)| upper.is_none_or(|hi| k.as_slice() < hi))
                        .cloned()
                        .collect();
                    for direction in [ScanDirection::Forward, ScanDirection::Reverse] {
                        let got = db
                            .scan_cf("default", lower, upper, direction)
                            .expect("bounded scan");
                        assert_eq!(got, want, "round {round}: {lower:?}..{upper:?}");
                        want.reverse();
                    }
                }
            }
        }
        assert!(repeated > 0, "control: one key has several rows in memory");
        assert!(
            in_both > 0,
            "control: one key has rows in memory and on disk"
        );
    }

    #[test]
    fn a_bounded_scan_visits_only_the_memtable_rows_of_its_range() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["default"]).expect("open");
        let cf_id = db.cf_id("default").expect("cf_id");
        for value in [b"old", b"new"] {
            let mut batch = WriteBatch::default();
            for i in 0..1_000 {
                batch.put_cf(cf_id, format!("key/{i:04}").as_bytes(), value);
            }
            db.write_batch(&batch, false).expect("write");
        }
        // Two versions of each key, and one row past the end when there is one.
        let cases = [
            (None, None, 1_000, 2_000),
            (Some("key/0500"), Some("key/0503"), 3, 7),
            (Some("key/0997"), None, 3, 6),
            (None, Some("key/0003"), 3, 7),
            (Some("key/0500"), Some("key/0500"), 0, 1),
            (Some("key/0503"), Some("key/0500"), 0, 1),
        ];
        for direction in [ScanDirection::Forward, ScanDirection::Reverse] {
            for (lower, upper, found, visited) in cases {
                SCANNED_ROWS.with(|rows| rows.set(0));
                let got = db
                    .scan_cf(
                        "default",
                        lower.map(str::as_bytes),
                        upper.map(str::as_bytes),
                        direction,
                    )
                    .expect("scan");
                assert_eq!(got.len(), found, "{lower:?}..{upper:?}");
                assert!(got.iter().all(|(_, value)| value == b"new"));
                let rows = SCANNED_ROWS.with(|rows| rows.get());
                assert_eq!(rows, visited, "{lower:?}..{upper:?}");
            }
        }
    }

    #[test]
    fn exclusive_lock_rejects_second_writer_until_dropped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["default"]).expect("first open");

        let err = match Db::open_rw(dir.path(), &["default"]) {
            Ok(_) => panic!("second writer open should fail while LOCK is held"),
            Err(err) => err,
        };
        match err {
            Error::Io(io_err) => {
                assert_eq!(io_err.kind(), std::io::ErrorKind::WouldBlock);
                assert!(
                    io_err.to_string().contains("LOCK is already held"),
                    "unexpected error: {io_err}"
                );
            }
            other => panic!("expected WouldBlock Io error, got {other:?}"),
        }

        drop(db);
        Db::open_rw(dir.path(), &["default"]).expect("reopen after drop");
    }

    #[test]
    fn per_file_blob_gc_reclaims_pinned_dead_blob_below_global_threshold() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["default"]).expect("open");
        let cf_id = db.cf_id("default").expect("cf_id");

        // Flush 1: one large 200 KiB "video" blob + one 4 KiB "bitfield" survivor in the same .blob file.
        let mut batch = WriteBatch::default();
        batch.put_cf(cf_id, b"vid/0", &vec![0xABu8; 200 * 1024]);
        batch.put_cf(cf_id, b"bitfield/0", &vec![0xCDu8; 4096]);
        db.write_batch(&batch, false).expect("write flush 1");
        db.flush_cf("default").expect("flush 1");

        // Flush 2..7: 6x 200 KiB live .blob files (1.2 MiB total live) so deleting vid/0
        // creates only ~14% global garbage (well below the 25% global threshold), while
        // blob file 1 itself is ~98% dead (pinned only by the 4 KiB bitfield survivor).
        for i in 1..=6u8 {
            let mut b = WriteBatch::default();
            b.put_cf(cf_id, format!("keep/{i}").as_bytes(), &vec![i; 200 * 1024]);
            db.write_batch(&b, false).expect("write keep");
            db.flush_cf("default").expect("flush keep");
        }

        // Delete only the 200 KiB video block from flush 1, leaving bitfield/0 alive.
        let mut del = WriteBatch::default();
        del.delete_range_cf(cf_id, b"vid/0", b"vid/1");
        db.write_batch(&del, false).expect("delete range");

        // Routine compaction (`relocate_blobs = false`) must still relocate blob file 1
        // because its own per-file garbage is >= 50%.
        db.compact_cf("default", false).expect("compact");

        let garb = db.live_blob_file_garbage_size("default").expect("garb");
        assert_eq!(
            garb, 0,
            "pinned 98%-dead blob file must be relocated and reclaimed"
        );
        assert_eq!(
            db.get_cf("default", b"bitfield/0").expect("get bitfield"),
            Some(vec![0xCDu8; 4096])
        );
        assert_eq!(db.get_cf("default", b"vid/0").expect("get deleted"), None);
        assert_eq!(
            db.get_cf("default", b"keep/6").expect("get keep"),
            Some(vec![6u8; 200 * 1024])
        );
    }

    #[test]
    fn non_bottommost_l0_to_l1_clips_and_coalesces_range_tombstones_across_rounds() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_target_sst_size(4 * 1024);
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        // Seed an L6 SST to make L0->L1 compaction non-bottommost (matching a RocksDB-migrated
        // relay DB whose historical SSTs live in L6).
        {
            let mut seed = WriteBatch::default();
            for i in 0u32..40 {
                seed.put_cf(cf_id, format!("k{i:04}").as_bytes(), b"old-l6-value");
            }
            seed.put_cf(cf_id, b"gap:hidden", b"must-stay-hidden-in-l6");
            db.write_batch(&seed, false).expect("seed write");
            db.flush_cf("corestore").expect("seed flush");
            // Move the L0 SST to L6 in memory & MANIFEST to mirror legacy RocksDB L6 placement.
            let mut state = db.state.write().unwrap();
            let cf = state.cfs.get_mut("corestore").unwrap();
            let l0_sst = cf.levels[0].pop().expect("seed l0");
            while cf.levels.len() <= 6 {
                cf.levels.push(Vec::new());
            }
            let mut meta = l0_sst.meta.clone();
            meta.level = 6;
            cf.levels[6].push(Arc::new(OpenedSst {
                meta,
                reader: Arc::clone(&l0_sst.reader),
            }));
            cf.rebuild_sst_range_dels();
        }

        // Issue wide range tombstones (including duplicates and a gap tombstone covering
        // `gap:hidden`) and trigger 4 full rounds of non-bottommost L0->L1 compaction across
        // many small L1 shards.
        let payload = vec![0x5Au8; 512];
        for round in 0u32..4 {
            for flush in 0u32..L0_COMPACTION_TRIGGER as u32 {
                let mut b = WriteBatch::default();
                if flush == 0 {
                    // Wide overlapping + duplicate tombstones spanning almost the entire keyspace.
                    b.delete_range_cf(cf_id, b"k0000", b"k0030");
                    b.delete_range_cf(cf_id, b"k0000", b"k0030");
                    b.delete_range_cf(cf_id, b"k0010", b"k0035");
                    b.delete_range_cf(cf_id, b"gap:", b"gap;");
                }
                // Newer keys written after tombstones + untouched keys outside tombstones.
                for j in 0u32..8 {
                    let idx = flush * 8 + j;
                    let key = format!("k{:04}", 20 + idx);
                    b.put_cf(
                        cf_id,
                        key.as_bytes(),
                        &[&payload[..], &round.to_be_bytes()[..]].concat(),
                    );
                }
                db.write_batch(&b, false).expect("round write");
                db.flush_cf("corestore").expect("round flush");
            }
            assert_eq!(db.l0_file_count("corestore").unwrap(), 0);
        }

        let l1_count = db.l1_file_count("corestore").unwrap();
        let total_rdels = db.total_sst_range_tombstone_count("corestore").unwrap();
        assert!(
            l1_count >= 5,
            "expected multi-shard L1 (>= 5 shards), got {l1_count}"
        );
        // Without clipping + coalescing, 4 rounds across >= 5 shards would explode to 5^4+ copies.
        // With clipping + coalescing, each tombstone span splits at most once per shard boundary.
        assert!(
            total_rdels <= l1_count * 4,
            "range tombstone amplification detected: {total_rdels} tombstones across {l1_count} L1 shards"
        );

        // Visibility invariants:
        // 1. L6 keys under wide tombstones without newer writes remain hidden.
        for i in 0u32..20 {
            let key = format!("k{i:04}");
            assert_eq!(
                db.get_cf("corestore", key.as_bytes()).unwrap(),
                None,
                "deleted L6 key {key} resurrected"
            );
        }
        // 2. Gap tombstone with zero surviving L1 keys still hides L6 key.
        assert_eq!(
            db.get_cf("corestore", b"gap:hidden").unwrap(),
            None,
            "gap range tombstone was dropped and resurrected L6 key"
        );
        // 3. Newer writes over tombstones remain visible with latest round's value.
        for idx in 20u32..84 {
            let key = format!("k{idx:04}");
            let expected = [&payload[..], &3u32.to_be_bytes()[..]].concat();
            assert_eq!(
                db.get_cf("corestore", key.as_bytes()).unwrap().as_deref(),
                Some(expected.as_slice()),
                "live key {key} missing or stale"
            );
        }
        // 4. L1 SSTs remain non-overlapping.
        {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            assert!(
                !cf.l1_has_overlap,
                "L1 must remain strictly non-overlapping"
            );
        }
    }

    #[test]
    fn high_volume_overlapping_range_tombstones_compact_rapidly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        let mut batch = WriteBatch::default();
        for i in 0u32..5_000 {
            batch.put_cf(cf_id, format!("key/{i:06}").as_bytes(), b"v1");
        }
        db.write_batch(&batch, false).expect("write keys");
        db.flush_cf("corestore").expect("flush keys");

        // Write 4,000 overlapping/duplicate range tombstones covering [key/000000, key/004000).
        let mut del = WriteBatch::default();
        for i in 0u32..4_000 {
            let lo = (i % 500) * 4;
            let hi = (lo + 2000).min(4000);
            del.delete_range_cf(
                cf_id,
                format!("key/{lo:06}").as_bytes(),
                format!("key/{hi:06}").as_bytes(),
            );
        }
        del.delete_range_cf(cf_id, b"key/000000", b"key/004000");
        db.write_batch(&del, false).expect("write rdels");
        db.flush_cf("corestore").expect("flush rdels");

        let start = Instant::now();
        db.compact_cf("corestore", false).expect("compact");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "compaction with 5k keys x 4k overlapping tombstones took too long: {elapsed:?}"
        );

        assert_eq!(db.total_sst_range_tombstone_count("corestore").unwrap(), 0);
        assert_eq!(db.get_cf("corestore", b"key/000000").unwrap(), None);
        assert_eq!(db.get_cf("corestore", b"key/003999").unwrap(), None);
        assert_eq!(
            db.get_cf("corestore", b"key/004000").unwrap().as_deref(),
            Some(b"v1".as_slice())
        );
        let remaining = db
            .scan_cf("corestore", None, None, ScanDirection::Forward)
            .unwrap();
        assert_eq!(remaining.len(), 1_000);
    }

    #[test]
    fn concurrent_reads_and_scans_proceed_during_compaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(Db::open_rw(dir.path(), &["corestore"]).expect("open"));
        db.set_target_sst_size(32 * 1024);
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        let blob = vec![0x77u8; 8 * 1024];
        for f in 0u32..4 {
            let mut b = WriteBatch::default();
            for i in 0u32..64 {
                let key = format!("k/{f:02}/{i:04}");
                b.put_cf(cf_id, key.as_bytes(), &blob);
            }
            db.write_batch(&b, false).expect("write");
            db.flush_cf("corestore").expect("flush");
        }

        let start_barrier = Arc::new(Barrier::new(2));
        let done = Arc::new(AtomicBool::new(false));
        let compact_db = Arc::clone(&db);
        let compact_barrier = Arc::clone(&start_barrier);
        let compact_done = Arc::clone(&done);

        let compactor = std::thread::spawn(move || {
            compact_barrier.wait();
            for _ in 0..3 {
                compact_db.compact_cf("corestore", true).expect("compact");
            }
            compact_done.store(true, Ordering::Release);
        });

        start_barrier.wait();
        let mut reads = 0usize;
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done.load(Ordering::Acquire) && Instant::now() < deadline {
            let got = db
                .get_cf("corestore", b"k/00/0000")
                .expect("concurrent get");
            assert_eq!(got.as_deref(), Some(blob.as_slice()));
            let scan = db
                .scan_cf(
                    "corestore",
                    Some(b"k/01/0000"),
                    Some(b"k/01/0005"),
                    ScanDirection::Forward,
                )
                .expect("concurrent scan");
            assert_eq!(scan.len(), 5);
            reads += 1;
        }
        compactor.join().expect("compactor join");
        assert!(
            reads > 0,
            "expected concurrent readers to complete while compaction was running"
        );
    }

    #[test]
    fn cancel_compaction_stops_cleanly_without_poisoning_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        let mut b = WriteBatch::default();
        b.put_cf(cf_id, b"a", b"1");
        db.write_batch(&b, false).expect("write");
        db.flush_cf("corestore").expect("flush");

        db.cancel_compaction();
        let err = db
            .compact_cf("corestore", true)
            .expect_err("cancelled compaction should return Interrupted");
        assert!(is_cancelled_err(&err), "expected Interrupted, got {err:?}");

        // Writes and reads still work cleanly (DB was not poisoned).
        let mut b2 = WriteBatch::default();
        b2.put_cf(cf_id, b"b", b"2");
        db.write_batch(&b2, false).expect("write after cancel");
        assert_eq!(
            db.get_cf("corestore", b"a").unwrap().as_deref(),
            Some(b"1".as_slice())
        );
        assert_eq!(
            db.get_cf("corestore", b"b").unwrap().as_deref(),
            Some(b"2".as_slice())
        );
    }

    #[test]
    fn sentinel_boundary_shards_do_not_chain_select_during_l0_to_l1_compaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_target_sst_size(4 * 1024);
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        // Place one SST in L6 so L0->L1 compaction is non-bottommost and retains clipped
        // range tombstones on shard boundaries.
        {
            let mut seed = WriteBatch::default();
            seed.put_cf(cf_id, b"k0000", b"l6-old");
            db.write_batch(&seed, false).expect("seed");
            db.flush_cf("corestore").expect("seed flush");
            let mut state = db.state.write().unwrap();
            let cf = state.cfs.get_mut("corestore").unwrap();
            let l0_sst = cf.levels[0].pop().expect("seed l0");
            while cf.levels.len() <= 6 {
                cf.levels.push(Vec::new());
            }
            let mut meta = l0_sst.meta.clone();
            meta.level = 6;
            cf.levels[6].push(Arc::new(OpenedSst {
                meta,
                reader: Arc::clone(&l0_sst.reader),
            }));
            cf.rebuild_sst_range_dels();
        }

        // Write a wide range tombstone spanning multiple L1 shards plus enough keys after it
        // to split into >= 4 L1 shards sharing RangeDeletion sentinel boundaries.
        let payload = vec![0x22u8; 512];
        for flush in 0..L0_COMPACTION_TRIGGER {
            let mut b = WriteBatch::default();
            if flush == 0 {
                b.delete_range_cf(cf_id, b"k0000", b"k9999");
            }
            for j in 0..8 {
                let idx = flush * 8 + j;
                b.put_cf(cf_id, format!("k{idx:04}").as_bytes(), &payload);
            }
            db.write_batch(&b, false).expect("write");
            db.flush_cf("corestore").expect("flush");
        }
        assert_eq!(db.l0_file_count("corestore").unwrap(), 0);

        let before_l1: Vec<(u64, bool)> = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            assert!(!cf.l1_has_overlap, "split L1 must be non-overlapping");
            cf.levels[1]
                .iter()
                .map(|s| (s.meta.number, is_range_del_sentinel(&s.meta.largest)))
                .collect()
        };
        assert!(
            before_l1.len() >= 4,
            "expected >= 4 L1 shards, got {}",
            before_l1.len()
        );
        assert!(
            before_l1[..before_l1.len() - 1]
                .iter()
                .all(|(_, is_sent)| *is_sent),
            "expected adjacent shards to split on RangeDeletion sentinel boundaries: {before_l1:?}"
        );

        // Trigger a second L0->L1 compaction touching ONLY the first key (`k0000`) in shard 0.
        for round in 0..L0_COMPACTION_TRIGGER {
            let mut b = WriteBatch::default();
            b.put_cf(cf_id, b"k0000", format!("updated-{round}").as_bytes());
            db.write_batch(&b, false).expect("update k0000");
            db.flush_cf("corestore").expect("flush k0000");
        }
        assert_eq!(db.l0_file_count("corestore").unwrap(), 0);

        let after_l1_nums: HashSet<u64> = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            cf.levels[1].iter().map(|s| s.meta.number).collect()
        };
        let preserved_tail = before_l1[1..]
            .iter()
            .filter(|(num, _)| after_l1_nums.contains(num))
            .count();
        assert_eq!(
            preserved_tail,
            before_l1.len() - 1,
            "all downstream sentinel-split L1 shards must remain untouched (no chain-selection); before={before_l1:?} after={after_l1_nums:?}"
        );
        assert_eq!(
            db.get_cf("corestore", b"k0000").unwrap().as_deref(),
            Some(format!("updated-{}", L0_COMPACTION_TRIGGER - 1).as_bytes())
        );
        assert_eq!(
            db.get_cf("corestore", b"k0063").unwrap().as_deref(),
            Some(payload.as_slice())
        );
    }

    #[test]
    fn compact_range_reclaims_target_range_without_touching_unrelated_sst_or_blob() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        let payload_a = vec![0xabu8; 16 * 1024];
        let payload_c = vec![0xcdu8; 16 * 1024];

        // Flush range A ([a00..=a07]) into its own SST + blob file.
        let mut ba = WriteBatch::default();
        for i in 0u8..8 {
            ba.put_cf(cf_id, format!("a{i:02}").as_bytes(), &payload_a);
        }
        db.write_batch(&ba, false).expect("write A");
        db.flush_cf("corestore").expect("flush A");

        let (sst_a_num, blob_a_num) = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            assert_eq!(cf.levels[0].len(), 1);
            assert_eq!(cf.blob_files.len(), 1);
            (
                cf.levels[0][0].meta.number,
                *cf.blob_files.keys().next().unwrap(),
            )
        };

        // Flush range C ([c00..=c07]) into a completely separate SST + blob file.
        let mut bc = WriteBatch::default();
        for i in 0u8..8 {
            bc.put_cf(cf_id, format!("c{i:02}").as_bytes(), &payload_c);
        }
        db.write_batch(&bc, false).expect("write C");
        db.flush_cf("corestore").expect("flush C");

        let (sst_c_num, blob_c_num) = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            let sst_c = cf.levels[0]
                .iter()
                .find(|s| s.meta.smallest.user_key.as_slice() == b"c00")
                .expect("sst C");
            let blob_c = *cf
                .blob_files
                .keys()
                .find(|&&n| n != blob_a_num)
                .expect("blob C");
            (sst_c.meta.number, blob_c)
        };
        assert_ne!(sst_a_num, sst_c_num);
        assert_ne!(blob_a_num, blob_c_num);

        // Delete [a00..a06) (leaving a06 and a07 alive) and run targeted range compaction on A.
        let mut del = WriteBatch::default();
        del.delete_range_cf(cf_id, b"a00", b"a06");
        db.write_batch(&del, false).expect("delete_range A");

        db.compact_range_cf("corestore", Some(b"a00"), Some(b"a07"), true)
            .expect("compact_range A");

        // Old SST A and old blob A must be reclaimed, while SST C and blob C remain identical.
        assert!(
            !dir.path().join(format!("{blob_a_num:06}.blob")).exists(),
            "dead blob file for compacted range A must be unlinked"
        );
        assert!(
            dir.path().join(format!("{sst_c_num:06}.sst")).exists(),
            "unrelated SST C must remain on disk"
        );
        assert!(
            dir.path().join(format!("{blob_c_num:06}.blob")).exists(),
            "unrelated blob C must remain on disk"
        );

        {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            let all_sst_nums: HashSet<u64> = cf
                .levels
                .iter()
                .flat_map(|lvl| lvl.iter().map(|s| s.meta.number))
                .collect();
            assert!(
                !all_sst_nums.contains(&sst_a_num),
                "old SST A should have been replaced"
            );
            assert!(
                all_sst_nums.contains(&sst_c_num),
                "unrelated SST C file number must stay untouched"
            );
            assert!(
                !cf.blob_files.contains_key(&blob_a_num),
                "old blob A should be removed from manifest"
            );
            assert!(
                cf.blob_files.contains_key(&blob_c_num),
                "unrelated blob C file number must stay untouched"
            );
            assert_eq!(
                cf.blob_files[&blob_c_num].garbage_blob_count, 0,
                "unrelated blob C must accumulate zero garbage"
            );
        }

        for i in 0u8..6 {
            assert_eq!(
                db.get_cf("corestore", format!("a{i:02}").as_bytes())
                    .unwrap(),
                None
            );
        }
        for i in 6u8..8 {
            assert_eq!(
                db.get_cf("corestore", format!("a{i:02}").as_bytes())
                    .unwrap()
                    .as_deref(),
                Some(payload_a.as_slice())
            );
        }
        for i in 0u8..8 {
            assert_eq!(
                db.get_cf("corestore", format!("c{i:02}").as_bytes())
                    .unwrap()
                    .as_deref(),
                Some(payload_c.as_slice())
            );
        }

        // Reopen read-only to confirm MANIFEST durability and clean recovery.
        drop(db);
        let ro = Db::open_read_only(dir.path()).expect("reopen ro");
        assert_eq!(ro.get_cf("corestore", b"a00").unwrap(), None);
        assert_eq!(
            ro.get_cf("corestore", b"a06").unwrap().as_deref(),
            Some(payload_a.as_slice())
        );
        assert_eq!(
            ro.get_cf("corestore", b"c07").unwrap().as_deref(),
            Some(payload_c.as_slice())
        );
    }

    #[test]
    fn compact_range_empty_overlap_is_noop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
        db.set_sync_on_flush(false);
        let cf_id = db.cf_id("corestore").expect("cf_id");

        let payload = vec![0x55u8; 8 * 1024];
        let mut b = WriteBatch::default();
        for i in 0u8..4 {
            b.put_cf(cf_id, format!("m{i:02}").as_bytes(), &payload);
        }
        db.write_batch(&b, false).expect("write");
        db.flush_cf("corestore").expect("flush");

        let before_next = db.next_file_number.load(Ordering::SeqCst);
        let (before_ssts, before_blobs) = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            let ssts: Vec<u64> = cf
                .levels
                .iter()
                .flat_map(|lvl| lvl.iter().map(|s| s.meta.number))
                .collect();
            let blobs: Vec<u64> = cf.blob_files.keys().copied().collect();
            (ssts, blobs)
        };

        // Ranges strictly below, strictly above, and inverted must all be fast no-ops.
        db.compact_range_cf("corestore", Some(b"a00"), Some(b"a99"), true)
            .expect("below");
        db.compact_range_cf("corestore", Some(b"z00"), Some(b"z99"), true)
            .expect("above");
        db.compact_range_cf("corestore", Some(b"m99"), Some(b"m00"), true)
            .expect("inverted");

        assert_eq!(
            db.next_file_number.load(Ordering::SeqCst),
            before_next,
            "no-op range compaction must not allocate any files"
        );
        let (after_ssts, after_blobs) = {
            let state = db.state.read().unwrap();
            let cf = state.cf("corestore").unwrap();
            let ssts: Vec<u64> = cf
                .levels
                .iter()
                .flat_map(|lvl| lvl.iter().map(|s| s.meta.number))
                .collect();
            let blobs: Vec<u64> = cf.blob_files.keys().copied().collect();
            (ssts, blobs)
        };
        assert_eq!(after_ssts, before_ssts);
        assert_eq!(after_blobs, before_blobs);
    }

    /// A tombstone in a selected SST may cover a key outside the requested range whose old
    /// value lives in an SST that the range does not touch. Dropping the tombstone without
    /// also compacting that SST would bring the deleted key back.
    #[test]
    fn compact_range_does_not_resurrect_keys_deleted_outside_the_range() {
        for use_range_delete in [false, true] {
            let dir = tempfile::tempdir().expect("tempdir");
            let db = Db::open_rw(dir.path(), &["corestore"]).expect("open");
            db.set_sync_on_flush(false);
            let cf_id = db.cf_id("corestore").expect("cf_id");

            // Older SST [k031, k040], fully outside the compacted range.
            let mut old = WriteBatch::default();
            old.put_cf(cf_id, b"k031", b"deleted later");
            old.put_cf(cf_id, b"k040", b"live");
            db.write_batch(&old, false).expect("write old");
            db.flush_cf("corestore").expect("flush old");

            // Newer SST starts inside the range and deletes k031 outside it.
            let mut new = WriteBatch::default();
            new.put_cf(cf_id, b"k020", b"in range");
            if use_range_delete {
                new.delete_range_cf(cf_id, b"k030", b"k035");
            } else {
                new.delete_cf(cf_id, b"k031");
            }
            db.write_batch(&new, false).expect("write new");
            db.flush_cf("corestore").expect("flush new");
            assert_eq!(db.get_cf("corestore", b"k031").unwrap(), None);

            db.compact_range_cf("corestore", Some(b"k010"), Some(b"k025"), false)
                .expect("compact_range");

            let check = |db: &Db| {
                assert_eq!(
                    db.get_cf("corestore", b"k031").unwrap(),
                    None,
                    "deleted key came back (use_range_delete={use_range_delete})"
                );
                assert_eq!(
                    db.get_cf("corestore", b"k020").unwrap().as_deref(),
                    Some(b"in range".as_slice())
                );
                assert_eq!(
                    db.get_cf("corestore", b"k040").unwrap().as_deref(),
                    Some(b"live".as_slice())
                );
            };
            check(&db);
            drop(db);
            check(&Db::open_read_only(dir.path()).expect("reopen"));
        }
    }
}
