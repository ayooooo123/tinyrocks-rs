//! Unified RocksDB 10.x-compatible database engine: read, write, WAL, flush, BlobDB, and compaction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::BufWriter;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::blob::{self, BlobFileReader, BlobFileWriter, BlobIndex};
use crate::coding::CompressionType;
use crate::fs_ops::{self, HookedFile, IoTarget};
use crate::keys::{InternalKey, ParsedInternalKey, ValueType};
use crate::log::LogWriter;
use crate::manifest::{BlobFileMeta, SstFileMeta, VersionState};
use crate::manifest_writer::{self, VersionEditBuilder};
use crate::range_del::{RangeTombstone, max_covering_seqno};
use crate::sst::SstReader;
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

type KeyVersion = (u64, ValueType, Vec<u8>);
type VersionsByUserKey = BTreeMap<Vec<u8>, Vec<KeyVersion>>;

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
    reader: SstReader,
}

struct ColumnFamilyEngine {
    id: u32,
    log_number: u64,
    memtable: MemTable,
    memtable_bytes: usize,
    levels: Vec<Vec<OpenedSst>>,
    blob_files: BTreeMap<u64, BlobFileMeta>,
    all_range_dels: Vec<RangeTombstone>,
    next_epoch: u64,
}

impl ColumnFamilyEngine {
    fn rebuild_range_dels(&mut self) {
        self.all_range_dels.clear();
        self.all_range_dels
            .extend(self.memtable.range_dels.iter().cloned());
        for lvl in &self.levels {
            for sst in lvl {
                self.all_range_dels
                    .extend(sst.reader.range_dels.iter().cloned());
            }
        }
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

pub struct Db {
    dir: PathBuf,
    memory: bool,
    read_only: bool,
    _lock_file: Option<File>,
    manifest_name: String,
    next_file_number: u64,
    last_sequence: u64,
    active_wal_number: u64,
    active_wal_dir_synced: bool,
    live_wals: Vec<u64>,
    unsynced_live_wals: BTreeSet<u64>,
    wal_writer: Option<LogWriter<BufWriter<HookedFile>>>,
    write_poisoned: Option<String>,
    wal_recovery_corruption: Option<String>,
    cfs: BTreeMap<String, ColumnFamilyEngine>,
    cf_id_to_name: HashMap<u32, String>,
    blob_readers: Mutex<HashMap<u64, Arc<BlobFileReader>>>,
    write_buffer_bytes: usize,
    blob_file_size: u64,
    target_sst_bytes: usize,
    sync_on_flush: bool,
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
                    blob_files: BTreeMap::new(),
                    all_range_dels: Vec::new(),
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
            _lock_file: None,
            manifest_name: String::new(),
            next_file_number: 1,
            last_sequence: 0,
            active_wal_number: 0,
            active_wal_dir_synced: true,
            live_wals: Vec::new(),
            unsynced_live_wals: BTreeSet::new(),
            wal_writer: None,
            write_poisoned: None,
            wal_recovery_corruption: None,
            cfs,
            cf_id_to_name,
            blob_readers: Mutex::new(HashMap::new()),
            write_buffer_bytes: DEFAULT_WRITE_BUFFER_BYTES,
            blob_file_size: DEFAULT_BLOB_FILE_SIZE,
            target_sst_bytes: DEFAULT_TARGET_L1_SST_BYTES,
            sync_on_flush: true,
        })
    }

    pub fn set_blob_file_size(&mut self, bytes: u64) {
        self.blob_file_size = bytes.max(64 * 1024);
    }

    pub fn set_write_buffer_size(&mut self, bytes: usize) {
        self.write_buffer_bytes = bytes.max(64 * 1024);
    }

    /// Sets the target raw payload size per non-overlapping L1 SST file.
    pub fn set_target_sst_size(&mut self, bytes: usize) {
        self.target_sst_bytes = bytes.max(4 * 1024);
    }

    /// Controls whether routine memtable flushes and compactions invoke `sync_data()`
    /// (which issues `F_FULLFSYNC` on macOS). Explicit `flush_wal(true)` always syncs.
    pub fn set_sync_on_flush(&mut self, sync: bool) {
        self.sync_on_flush = sync;
    }

    fn check_writable(&self) -> Result<()> {
        if self.read_only {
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

    fn run_or_poison<T>(&mut self, res: Result<T>) -> Result<T> {
        if let Err(ref err) = res {
            self.poison_writes(err);
        }
        res
    }

    fn open_internal(dir: &Path, requested_cfs: &[&str], read_only: bool) -> Result<Self> {
        let lock_file = if read_only {
            None
        } else {
            let lf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(dir.join("LOCK"))?;
            try_lock_exclusive(&lf)?;
            Some(lf)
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
                    let reader = SstReader::open(&sst_path)?;
                    opened.push(OpenedSst {
                        meta: meta.clone(),
                        reader,
                    });
                }
                opened_levels.push(opened);
            }
            for &bnum in cf_state.blob_files.keys() {
                if bnum >= next_file_number {
                    next_file_number = bnum + 1;
                }
            }

            let engine = ColumnFamilyEngine {
                id: cf_state.id,
                log_number: cf_state.log_number,
                memtable: MemTable::default(),
                memtable_bytes: 0,
                levels: opened_levels,
                blob_files: cf_state.blob_files.clone(),
                all_range_dels: Vec::new(),
                next_epoch: max_epoch + 1,
            };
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
            cf.rebuild_range_dels();
        }

        // Open a fresh WAL file for new writes when read-write.
        // - If WAL point-in-time recovery stopped on corruption: durably flush recovered
        //   memtables to SST/blobs, advance every CF's manifest log_number past the corrupt
        //   and any later WALs, retire only those WALs, and never delete SST/blob files.
        // - Otherwise: repair any torn tail on the newest WAL before it becomes an older WAL,
        //   open the new WAL, and clean up orphaned files.
        let (active_wal_number, live_wals, unsynced_live_wals, wal_writer) = if read_only {
            (0, Vec::new(), BTreeSet::new(), None)
        } else if wal_recovery_corruption.is_some() {
            let mut flushed_by_cf: Vec<(String, FlushedMemtable, SstReader)> = Vec::new();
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
                let flushed = write_memtable_files(
                    dir,
                    &mut next_file_number,
                    DEFAULT_BLOB_FILE_SIZE,
                    true,
                    cf.id,
                    cf_name,
                    cf.next_epoch,
                    entries,
                    &cf.memtable.range_dels,
                )?;
                let sst_path = dir.join(format!("{:06}.sst", flushed.sst_meta.number));
                let reader = SstReader::open(&sst_path)?;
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
                        OpenedSst {
                            meta: flushed.sst_meta,
                            reader,
                        },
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
                    cf.rebuild_range_dels();
                }
            }
            for cf in cfs.values_mut() {
                cf.log_number = wal_num;
            }

            // Retire only the obsolete WALs strictly after MANIFEST + SSTs are durable.
            // Never delete SST or blob files during WAL-corruption recovery.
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
            _lock_file: lock_file,
            manifest_name,
            next_file_number,
            last_sequence,
            active_wal_number,
            active_wal_dir_synced: true,
            live_wals,
            unsynced_live_wals,
            wal_writer,
            write_poisoned: None,
            wal_recovery_corruption,
            cfs,
            cf_id_to_name,
            blob_readers: Mutex::new(HashMap::new()),
            write_buffer_bytes: DEFAULT_WRITE_BUFFER_BYTES,
            blob_file_size: DEFAULT_BLOB_FILE_SIZE,
            target_sst_bytes: DEFAULT_TARGET_L1_SST_BYTES,
            sync_on_flush: true,
        })
    }

    /// Returns a diagnostic message if point-in-time WAL recovery stopped at a corrupt WAL
    /// record while opening this database.
    pub fn wal_recovery_corruption(&self) -> Option<&str> {
        self.wal_recovery_corruption.as_deref()
    }

    pub fn cf_id(&self, cf_name: &str) -> Result<u32> {
        Ok(self.cf(cf_name)?.id)
    }

    /// Number of L0 SST files currently in `cf_name` (useful for diagnostics/tests).
    pub fn l0_file_count(&self, cf_name: &str) -> Result<usize> {
        Ok(self.cf(cf_name)?.levels.first().map_or(0, Vec::len))
    }

    /// Number of L1 SST files currently in `cf_name` (useful for diagnostics/tests).
    pub fn l1_file_count(&self, cf_name: &str) -> Result<usize> {
        Ok(self.cf(cf_name)?.levels.get(1).map_or(0, Vec::len))
    }

    pub fn live_blob_file_size(&self, cf_name: &str) -> Result<u64> {
        let cf = self.cf(cf_name)?;
        if self.memory {
            // In memory mode, sum live >= MIN_BLOB_SIZE values currently held in RAM.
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
            let total: u64 = latest
                .into_iter()
                .filter_map(|(k, (seq, mv))| {
                    if max_covering_seqno(&cf.all_range_dels, k).is_some_and(|t| t >= seq) {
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
        Ok(self.cf(cf_name)?.live_blob_file_garbage_size())
    }

    pub fn write_batch(&mut self, batch: &WriteBatch, disable_wal: bool) -> Result<()> {
        self.check_writable()?;
        if batch.is_empty() {
            return Ok(());
        }

        let first_seq = self.last_sequence + 1;
        if !disable_wal && !self.memory {
            let Some(w) = self.wal_writer.as_mut() else {
                let err = Error::Io(std::io::Error::other(
                    "WAL writer missing on writable disk database",
                ));
                self.poison_writes(&err);
                return Err(err);
            };
            let encoded = wal::encode_write_batch(first_seq, &batch.ops);
            if let Err(err) = w.add_record(&encoded).and_then(|()| w.flush()) {
                self.poison_writes(&err);
                return Err(err);
            }
            self.unsynced_live_wals.insert(self.active_wal_number);
        }

        let mut seq = first_seq;
        let mut cfs_to_flush: Vec<String> = Vec::new();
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
            let cf = self.cfs.get_mut(&cf_name).unwrap();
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
                    let rdel = RangeTombstone {
                        start: start.clone(),
                        end: end.clone(),
                        seqno: seq,
                    };
                    cf.memtable.range_dels.push(rdel.clone());
                    cf.all_range_dels.push(rdel);
                }
            }
            if cf.memtable_bytes >= self.write_buffer_bytes && !cfs_to_flush.contains(&cf_name) {
                cfs_to_flush.push(cf_name);
            }
            seq += 1;
        }
        self.last_sequence = seq - 1;

        if !self.memory {
            for cf_name in cfs_to_flush {
                self.flush_cf(&cf_name)?;
            }
        }
        Ok(())
    }

    pub fn flush_wal(&mut self, sync: bool) -> Result<()> {
        if self.read_only || self.memory {
            return Ok(());
        }
        self.check_writable()?;
        let Some(w) = self.wal_writer.as_mut() else {
            let err = Error::Io(std::io::Error::other(
                "WAL writer missing on writable disk database",
            ));
            self.poison_writes(&err);
            return Err(err);
        };
        if let Err(err) = w.flush() {
            self.poison_writes(&err);
            return Err(err);
        }
        if sync {
            if let Err(err) = w.get_ref().get_ref().sync_data().map_err(Error::from) {
                self.poison_writes(&err);
                return Err(err);
            }
            self.unsynced_live_wals.remove(&self.active_wal_number);
            // Sync any still-live prior WAL files retained for other column families.
            let prior_wals: Vec<u64> = self.unsynced_live_wals.iter().copied().collect();
            for wal_num in prior_wals {
                let wal_path = self.dir.join(format!("{wal_num:06}.log"));
                let sync_res = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .and_then(|f| fs_ops::sync_data(&f, &wal_path, IoTarget::Wal))
                    .map_err(Error::from);
                if let Err(err) = sync_res {
                    self.poison_writes(&err);
                    return Err(err);
                }
                self.unsynced_live_wals.remove(&wal_num);
            }
            if !self.active_wal_dir_synced {
                if let Err(err) = manifest_writer::sync_dir(&self.dir) {
                    self.poison_writes(&err);
                    return Err(err);
                }
                self.active_wal_dir_synced = true;
            }
        }
        Ok(())
    }

    /// Flushes the column family's memtable into a format-v6 L0 SST + integrated `.blob` file,
    /// commits to `MANIFEST`, and rotates the WAL.
    pub fn flush_cf(&mut self, cf_name: &str) -> Result<()> {
        self.check_writable()?;
        if self.memory {
            return Ok(());
        }
        let (cf_id, mem_entries, mem_rdels, epoch) = {
            let cf = self.cf(cf_name)?;
            if cf.memtable.entries.is_empty() && cf.memtable.range_dels.is_empty() {
                return Ok(());
            }
            let entries: Vec<(InternalKey, MemValue)> = cf
                .memtable
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            (
                cf.id,
                entries,
                cf.memtable.range_dels.clone(),
                cf.next_epoch,
            )
        };

        let write_res = write_memtable_files(
            &self.dir,
            &mut self.next_file_number,
            self.blob_file_size,
            self.sync_on_flush,
            cf_id,
            cf_name,
            epoch,
            mem_entries,
            &mem_rdels,
        );
        let FlushedMemtable {
            sst_meta,
            finished_blobs,
        } = self.run_or_poison(write_res)?;
        let sst_num = sst_meta.number;

        // Flush and (when `sync_on_flush` is enabled) sync the outgoing WAL and any other
        // still-live unsynced WALs BEFORE creating the replacement WAL file or committing
        // MANIFEST, so every older WAL is whole on disk before any newer WAL exists.
        if let Some(w) = self.wal_writer.as_mut() {
            if let Err(err) = w.flush() {
                self.poison_writes(&err);
                return Err(err);
            }
            if self.sync_on_flush {
                if let Err(err) = w.get_ref().get_ref().sync_data().map_err(Error::from) {
                    self.poison_writes(&err);
                    return Err(err);
                }
                self.unsynced_live_wals.remove(&self.active_wal_number);
            }
        }
        if self.sync_on_flush {
            let prior_wals: Vec<u64> = self.unsynced_live_wals.iter().copied().collect();
            for wal_num in prior_wals {
                let wal_path = self.dir.join(format!("{wal_num:06}.log"));
                let sync_res = OpenOptions::new()
                    .write(true)
                    .open(&wal_path)
                    .and_then(|f| fs_ops::sync_data(&f, &wal_path, IoTarget::Wal))
                    .map_err(Error::from);
                if let Err(err) = sync_res {
                    self.poison_writes(&err);
                    return Err(err);
                }
                self.unsynced_live_wals.remove(&wal_num);
            }
        }

        // Create the replacement WAL file before syncing directory entries, but do not
        // install it into `self.wal_writer` until the MANIFEST edit is durably published.
        let new_wal_num = self.next_file_number;
        self.next_file_number += 1;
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
        if self.sync_on_flush {
            let res = manifest_writer::sync_dir(&self.dir);
            self.run_or_poison(res)?;
        }

        // Open the newly written SST before publishing its MANIFEST edit.
        let reader = SstReader::open(&self.dir.join(format!("{sst_num:06}.sst")))?;

        let mut edit = VersionEditBuilder {
            column_family: cf_id,
            log_number: Some(new_wal_num),
            next_file_number: Some(self.next_file_number),
            last_sequence: Some(self.last_sequence),
            new_files: vec![sst_meta.clone()],
            ..Default::default()
        };
        for bs in &finished_blobs {
            edit.blob_additions
                .push((bs.file_number, bs.total_blob_count, bs.total_blob_bytes));
        }

        // Advance `log_number` for any other column family whose memtable is currently empty
        // (such as an unused `default` CF), matching RocksDB so obsolete WAL files are unlinked.
        let mut edits = vec![edit];
        let empty_other_cfs: Vec<(String, u32)> = self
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
        let manifest_res = manifest_writer::append_edits_with_sync(
            &self.dir,
            &self.manifest_name,
            &edits,
            self.sync_on_flush,
        );
        self.run_or_poison(manifest_res)?;

        // Install the replacement WAL and update in-memory state only after MANIFEST commit.
        self.wal_writer = Some(LogWriter::new(
            BufWriter::with_capacity(WAL_BUF_BYTES, new_wal_file),
            0,
        ));
        self.active_wal_number = new_wal_num;
        self.active_wal_dir_synced = self.sync_on_flush;
        self.live_wals.push(new_wal_num);

        let cf = self.cfs.get_mut(cf_name).unwrap();
        cf.memtable.entries.clear();
        cf.memtable.range_dels.clear();
        cf.memtable_bytes = 0;
        cf.log_number = new_wal_num;
        cf.next_epoch += 1;
        if cf.levels.is_empty() {
            cf.levels.push(Vec::new());
        }
        cf.levels[0].insert(
            0,
            OpenedSst {
                meta: sst_meta,
                reader,
            },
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
        cf.rebuild_range_dels();
        for (other_name, _) in empty_other_cfs {
            if let Some(other) = self.cfs.get_mut(&other_name) {
                other.log_number = new_wal_num;
            }
        }

        // Remove all obsolete WAL files no CF still depends on without scanning the directory.
        let min_cf_log = self.cfs.values().map(|c| c.log_number).min().unwrap_or(0);
        let dir = &self.dir;
        let unsynced = &mut self.unsynced_live_wals;
        self.live_wals.retain(|&num| {
            if num < min_cf_log && num != new_wal_num {
                let _ = fs_ops::remove_file(&dir.join(format!("{num:06}.log")), IoTarget::Wal);
                unsynced.remove(&num);
                false
            } else {
                true
            }
        });

        // Incremental L0 -> L1 merge when L0 fanout reaches the trigger (without relocating blobs).
        if self.cfs.get(cf_name).is_some_and(|c| {
            c.levels
                .first()
                .is_some_and(|l0| l0.len() >= L0_COMPACTION_TRIGGER)
        }) {
            self.compact_l0_to_l1(cf_name)?;
        }

        Ok(())
    }

    /// Merges all L0 SSTs with overlapping L1 SSTs into size-bounded, non-overlapping
    /// L1 SSTs without copying live `.blob` files or rewriting unrelated key ranges.
    fn compact_l0_to_l1(&mut self, cf_name: &str) -> Result<()> {
        self.check_writable()?;
        let (
            cf_id,
            epoch,
            selected_l1_nums,
            unselected_l1_starts,
            deleted_ssts,
            final_entries,
            final_rdels,
            dead_blobs,
        ) = {
            let cf = self.cf(cf_name)?;
            let l0 = match cf.levels.first() {
                Some(l) if !l.is_empty() => l,
                _ => return Ok(()),
            };

            let is_bottommost = cf.levels.iter().skip(2).all(Vec::is_empty);

            let mut deleted_ssts: Vec<(u32, u64)> = Vec::new();
            let mut by_user_key: VersionsByUserKey = BTreeMap::new();
            let mut merged_rdels: Vec<RangeTombstone> = Vec::new();
            let mut l0_rdels: Vec<RangeTombstone> = Vec::new();

            // Read the small L0 SSTs first so L1 selection checks actual L0 keys
            // and range tombstones rather than coarse `[smallest..largest]` bounds.
            // A single L0 SST that touches both metadata near key 0 and a video
            // core near the end of the keyspace would otherwise bridge across and
            // rewrite every untouched L1 shard in between.
            for sst in l0 {
                deleted_ssts.push((0, sst.meta.number));
                l0_rdels.extend(sst.reader.range_dels.iter().cloned());
                merged_rdels.extend(sst.reader.range_dels.iter().cloned());
                sst.reader.for_each_entry(|ikey, val| {
                    let parsed = ParsedInternalKey::parse(&ikey)?;
                    by_user_key
                        .entry(parsed.user_key.to_vec())
                        .or_default()
                        .push((parsed.seqno, parsed.value_type, val));
                    Ok(())
                })?;
            }

            // Select only L1 SSTs that contain at least one actual L0 key or
            // overlap an L0 range tombstone `[start, end)`.
            let mut selected_l1_nums: HashSet<u64> = HashSet::new();
            let mut unselected_l1_starts: Vec<Vec<u8>> = Vec::new();
            if let Some(l1) = cf.levels.get(1) {
                for sst in l1 {
                    let s_lo = sst.meta.smallest.user_key.as_slice();
                    let s_hi = sst.meta.largest.user_key.as_slice();
                    let key_hit = by_user_key
                        .range::<[u8], _>((Bound::Included(s_lo), Bound::Included(s_hi)))
                        .next()
                        .is_some();
                    let rdel_hit = l0_rdels
                        .iter()
                        .any(|rd| s_hi >= rd.start.as_slice() && s_lo < rd.end.as_slice());
                    if key_hit || rdel_hit {
                        selected_l1_nums.insert(sst.meta.number);
                    } else {
                        unselected_l1_starts.push(s_lo.to_vec());
                    }
                }
            }
            unselected_l1_starts.sort();

            if let Some(l1) = cf.levels.get(1) {
                for sst in l1 {
                    if !selected_l1_nums.contains(&sst.meta.number) {
                        continue;
                    }
                    deleted_ssts.push((1, sst.meta.number));
                    merged_rdels.extend(sst.reader.range_dels.iter().cloned());
                    sst.reader.for_each_entry(|ikey, val| {
                        let parsed = ParsedInternalKey::parse(&ikey)?;
                        by_user_key
                            .entry(parsed.user_key.to_vec())
                            .or_default()
                            .push((parsed.seqno, parsed.value_type, val));
                        Ok(())
                    })?;
                }
            }

            let mut final_entries: Vec<(InternalKey, Vec<u8>)> = Vec::new();
            let mut dead_blobs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();

            for (ukey, mut versions) in by_user_key {
                versions.sort_by_key(|v| std::cmp::Reverse(v.0));
                let tomb_seq = max_covering_seqno(&merged_rdels, &ukey);
                let mut kept_newest = false;

                for (seq, vtype, raw) in versions {
                    let covered = tomb_seq.is_some_and(|t| t >= seq);
                    if !kept_newest && !covered {
                        kept_newest = true;
                        match vtype {
                            ValueType::Value | ValueType::BlobIndex => {
                                final_entries
                                    .push((InternalKey::new(ukey.clone(), seq, vtype), raw));
                            }
                            ValueType::Deletion | ValueType::SingleDeletion if !is_bottommost => {
                                final_entries
                                    .push((InternalKey::new(ukey.clone(), seq, vtype), raw));
                            }
                            _ => {}
                        }
                    } else if vtype == ValueType::BlobIndex
                        && let Ok(BlobIndex::Blob {
                            file_number, size, ..
                        }) = BlobIndex::decode(&raw)
                    {
                        let rec_bytes = BLOB_RECORD_HEADER_SIZE + ukey.len() as u64 + size;
                        let e = dead_blobs.entry(file_number).or_insert((0, 0));
                        e.0 += 1;
                        e.1 += rec_bytes;
                    }
                }
            }

            let final_rdels = if is_bottommost {
                Vec::new()
            } else {
                merged_rdels
            };

            (
                cf.id,
                cf.next_epoch,
                selected_l1_nums,
                unselected_l1_starts,
                deleted_ssts,
                final_entries,
                final_rdels,
                dead_blobs,
            )
        };

        let split_res = self.write_split_l1_ssts(
            cf_id,
            cf_name,
            epoch,
            &final_entries,
            &final_rdels,
            &unselected_l1_starts,
        );
        let new_sst_metas = self.run_or_poison(split_res)?;

        if self.sync_on_flush && !new_sst_metas.is_empty() {
            let res = manifest_writer::sync_dir(&self.dir);
            self.run_or_poison(res)?;
        }

        let mut new_opened = Vec::with_capacity(new_sst_metas.len());
        for meta in &new_sst_metas {
            let reader = SstReader::open(&self.dir.join(format!("{:06}.sst", meta.number)))?;
            new_opened.push(OpenedSst {
                meta: meta.clone(),
                reader,
            });
        }

        let mut edit = VersionEditBuilder {
            column_family: cf_id,
            next_file_number: Some(self.next_file_number),
            last_sequence: Some(self.last_sequence),
            deleted_files: deleted_ssts.clone(),
            new_files: new_sst_metas,
            ..Default::default()
        };
        for (&bnum, &(gc, gb)) in &dead_blobs {
            edit.blob_garbages.push((bnum, gc, gb));
        }
        let manifest_res = manifest_writer::append_edits_with_sync(
            &self.dir,
            &self.manifest_name,
            &[edit],
            self.sync_on_flush,
        );
        self.run_or_poison(manifest_res)?;

        let dead_blob_files: Vec<u64> = {
            let cf = self.cfs.get_mut(cf_name).unwrap();
            cf.levels[0].clear();
            if cf.levels.len() < 2 {
                cf.levels.resize_with(2, Vec::new);
            }
            cf.levels[1].retain(|s| !selected_l1_nums.contains(&s.meta.number));
            cf.levels[1].extend(new_opened);
            cf.levels[1].sort_by(|a, b| a.meta.smallest.user_key.cmp(&b.meta.smallest.user_key));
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
            cf.rebuild_range_dels();
            unreferenced
        };

        for (_, sst_num) in deleted_ssts {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{sst_num:06}.sst")), IoTarget::Sst);
        }
        for bnum in &dead_blob_files {
            self.blob_readers.lock().unwrap().remove(bnum);
            let _ = fs_ops::remove_file(&self.dir.join(format!("{bnum:06}.blob")), IoTarget::Blob);
        }

        Ok(())
    }

    /// Full compaction of `cf_name` into a clean bottommost SST, dropping tombstones and
    /// accounting BlobDB garbage. When `relocate_blobs` is true (or garbage >= 25% of live
    /// blob bytes), rewrites surviving blobs into a fresh `.blob` file and unlinks obsolete files.
    pub fn compact_cf(&mut self, cf_name: &str, relocate_blobs: bool) -> Result<()> {
        self.check_writable()?;
        if self.memory {
            let cf = self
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
            let rdels = std::mem::take(&mut cf.memtable.range_dels);
            let mut new_bytes = 0usize;
            for (ukey, (seq, mv)) in latest {
                if max_covering_seqno(&rdels, &ukey).is_some_and(|t| t >= seq) {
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
            cf.rebuild_range_dels();
            return Ok(());
        }
        self.flush_cf(cf_name)?;

        // Match RocksDB's BottommostLevelCompaction::Skip: when `relocate_blobs` is false,
        // if no L0 files need merging, there is at most one non-empty level with no range
        // tombstones, and blob garbage is below the 25% threshold, skip rewriting bottommost SSTs.
        if !relocate_blobs {
            let cf = self.cf(cf_name)?;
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
            if l0_empty && non_empty_levels <= 1 && cf.all_range_dels.is_empty() && !needs_blob_gc {
                return Ok(());
            }
        }

        let (cf_id, deleted_ssts, live_entries, dead_blobs, epoch) = {
            let cf = self.cf(cf_name)?;
            let mut deleted_ssts: Vec<(u32, u64)> = Vec::new();
            // Keep ALL versions so we can accurately account for shadowed BlobIndex records.
            let mut by_user_key: VersionsByUserKey = BTreeMap::new();

            for (lvl_idx, lvl) in cf.levels.iter().enumerate() {
                for sst in lvl {
                    deleted_ssts.push((lvl_idx as u32, sst.meta.number));
                    sst.reader.for_each_entry(|ikey, val| {
                        let parsed = ParsedInternalKey::parse(&ikey)?;
                        by_user_key
                            .entry(parsed.user_key.to_vec())
                            .or_default()
                            .push((parsed.seqno, parsed.value_type, val));
                        Ok(())
                    })?;
                }
            }
            if deleted_ssts.is_empty() {
                return Ok(());
            }

            let mut live_entries: Vec<(InternalKey, Vec<u8>)> = Vec::new();
            let mut dead_blobs: BTreeMap<u64, (u64, u64)> = BTreeMap::new();

            for (ukey, mut versions) in by_user_key {
                versions.sort_by_key(|v| std::cmp::Reverse(v.0)); // newest first
                let tomb_seq = max_covering_seqno(&cf.all_range_dels, &ukey);
                let mut kept_newest = false;

                for (seq, vtype, raw) in versions {
                    let covered = tomb_seq.is_some_and(|t| t >= seq);
                    if !kept_newest && !covered {
                        kept_newest = true;
                        match vtype {
                            ValueType::Value | ValueType::BlobIndex => {
                                live_entries
                                    .push((InternalKey::new(ukey.clone(), seq, vtype), raw));
                            }
                            ValueType::Deletion | ValueType::SingleDeletion => {}
                            _ => {}
                        }
                    } else if vtype == ValueType::BlobIndex
                        && let Ok(BlobIndex::Blob {
                            file_number, size, ..
                        }) = BlobIndex::decode(&raw)
                    {
                        let rec_bytes = BLOB_RECORD_HEADER_SIZE + ukey.len() as u64 + size;
                        let e = dead_blobs.entry(file_number).or_insert((0, 0));
                        e.0 += 1;
                        e.1 += rec_bytes;
                    }
                }
            }
            (cf.id, deleted_ssts, live_entries, dead_blobs, cf.next_epoch)
        };

        // Decide which blob files to relocate. When `relocate_blobs` is explicitly requested,
        // relocate every surviving blob; when auto-triggered by >= 25% garbage, only relocate
        // blobs belonging to files that actually carry garbage so 0%-garbage files are never
        // re-read and rewritten during routine cache eviction.
        let mut relocate_set: HashSet<u64> = HashSet::new();
        if !relocate_blobs {
            let cf = self.cf(cf_name)?;
            let projected_live: u64 = cf
                .blob_files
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
            let projected_garb: u64 = cf
                .blob_files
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
            for b in cf.blob_files.values() {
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

        let mut final_entries = Vec::with_capacity(live_entries.len());
        let mut new_blob_writer: Option<BlobFileWriter> = None;
        let mut finished_new_blobs = Vec::new();
        let mut all_garbage = dead_blobs;

        for (ik, raw) in live_entries {
            if ik.value_type == ValueType::BlobIndex {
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
                            && bw.current_bytes() >= self.blob_file_size
                        {
                            let sync = self.sync_on_flush;
                            let stats = self.run_or_poison(
                                new_blob_writer.take().unwrap().finish_with_sync(sync),
                            )?;
                            finished_new_blobs.push(stats);
                        }
                        if new_blob_writer.is_none() {
                            let new_blob_num = self.next_file_number;
                            self.next_file_number += 1;
                            let bw = self.run_or_poison(BlobFileWriter::create(
                                &self.dir,
                                new_blob_num,
                                cf_id,
                            ))?;
                            new_blob_writer = Some(bw);
                        }
                        let bw = new_blob_writer.as_mut().unwrap();
                        let bnum = bw.file_number();
                        let (new_off, new_sz) = match bw.add_blob(&ik.user_key, &val) {
                            Ok(pos) => pos,
                            Err(err) => {
                                self.poison_writes(&err);
                                return Err(err);
                            }
                        };
                        let new_idx =
                            blob::encode_blob_index(bnum, new_off, new_sz, CompressionType::None);
                        final_entries.push((ik.clone(), new_idx));

                        // Mark old blob record as garbage.
                        let rec_bytes = BLOB_RECORD_HEADER_SIZE + ik.user_key.len() as u64 + size;
                        let e = all_garbage.entry(file_number).or_insert((0, 0));
                        e.0 += 1;
                        e.1 += rec_bytes;
                    } else {
                        final_entries.push((ik, raw));
                    }
                } else {
                    final_entries.push((ik, raw));
                }
            } else {
                final_entries.push((ik, raw));
            }
        }

        if let Some(bw) = new_blob_writer {
            let sync = self.sync_on_flush;
            let stats = self.run_or_poison(bw.finish_with_sync(sync))?;
            finished_new_blobs.push(stats);
        }

        let split_res = self.write_split_l1_ssts(cf_id, cf_name, epoch, &final_entries, &[], &[]);
        let new_sst_metas = self.run_or_poison(split_res)?;

        if self.sync_on_flush && (!finished_new_blobs.is_empty() || !new_sst_metas.is_empty()) {
            let res = manifest_writer::sync_dir(&self.dir);
            self.run_or_poison(res)?;
        }

        // Open new SSTs before publishing their MANIFEST edit.
        let mut new_opened = Vec::with_capacity(new_sst_metas.len());
        for meta in &new_sst_metas {
            let reader = SstReader::open(&self.dir.join(format!("{:06}.sst", meta.number)))?;
            new_opened.push(OpenedSst {
                meta: meta.clone(),
                reader,
            });
        }

        let mut edit = VersionEditBuilder {
            column_family: cf_id,
            next_file_number: Some(self.next_file_number),
            last_sequence: Some(self.last_sequence),
            deleted_files: deleted_ssts.clone(),
            new_files: new_sst_metas,
            ..Default::default()
        };
        for bs in &finished_new_blobs {
            edit.blob_additions
                .push((bs.file_number, bs.total_blob_count, bs.total_blob_bytes));
        }
        for (&bnum, &(gc, gb)) in &all_garbage {
            edit.blob_garbages.push((bnum, gc, gb));
        }
        let manifest_res = manifest_writer::append_edits_with_sync(
            &self.dir,
            &self.manifest_name,
            &[edit],
            self.sync_on_flush,
        );
        self.run_or_poison(manifest_res)?;

        let dead_blob_files: Vec<u64> = {
            let cf = self.cfs.get_mut(cf_name).unwrap();
            for lvl in &mut cf.levels {
                lvl.clear();
            }
            if cf.levels.len() < 2 {
                cf.levels.resize_with(2, Vec::new);
            }
            cf.levels[1].extend(new_opened);
            cf.levels[1].sort_by(|a, b| a.meta.smallest.user_key.cmp(&b.meta.smallest.user_key));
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
            cf.rebuild_range_dels();
            unreferenced
        };

        for (_, sst_num) in deleted_ssts {
            let _ = fs_ops::remove_file(&self.dir.join(format!("{sst_num:06}.sst")), IoTarget::Sst);
        }
        for bnum in &dead_blob_files {
            self.blob_readers.lock().unwrap().remove(bnum);
            let _ = fs_ops::remove_file(&self.dir.join(format!("{bnum:06}.blob")), IoTarget::Blob);
        }

        Ok(())
    }

    pub fn get_cf(&self, cf_name: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let cf = self.cf(cf_name)?;
        let tomb_seq = max_covering_seqno(&cf.all_range_dels, key);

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

        // 3. L1..L6 (non-overlapping).
        for lvl in cf.levels.iter().skip(1) {
            let pos = lvl.partition_point(|s| s.meta.largest.user_key.as_slice() < key);
            if let Some(sst) = lvl.get(pos)
                && key >= sst.meta.smallest.user_key.as_slice()
                && let Some(hit) = sst.reader.get(key)?
                && best.as_ref().is_none_or(|b| hit.0 > b.0)
            {
                best = Some(hit);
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
        let mut out = Vec::with_capacity(keys.len());
        for &k in keys {
            out.push(self.get_cf(cf_name, k)?);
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
        let cf = self.cf(cf_name)?;
        let mut merged: BTreeMap<Vec<u8>, (u64, ValueType, Vec<u8>)> = BTreeMap::new();

        for (ik, mv) in &cf.memtable.entries {
            if !in_bounds(&ik.user_key, lower, upper) {
                continue;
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

        let mut out = Vec::new();
        for (k, (seq, vtype, raw)) in merged {
            if max_covering_seqno(&cf.all_range_dels, &k).is_some_and(|t| t >= seq) {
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
            let mut cache = self.blob_readers.lock().unwrap();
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

    fn cf(&self, name: &str) -> Result<&ColumnFamilyEngine> {
        self.cfs
            .get(name)
            .ok_or_else(|| Error::NotFound(format!("column family {name:?} not found")))
    }

    /// Writes sorted `(InternalKey, Vec<u8>)` entries into one or more non-overlapping
    /// L1 SSTs bounded by `self.target_sst_bytes` and split cleanly around any unselected
    /// L1 SST ranges so RocksDB's non-overlapping L1 invariant is always preserved.
    fn write_split_l1_ssts(
        &mut self,
        cf_id: u32,
        cf_name: &str,
        epoch: u64,
        entries: &[(InternalKey, Vec<u8>)],
        range_dels: &[RangeTombstone],
        unselected_l1_starts: &[Vec<u8>],
    ) -> Result<Vec<SstFileMeta>> {
        if entries.is_empty() {
            if range_dels.is_empty() {
                return Ok(Vec::new());
            }
            let sst_num = self.next_file_number;
            self.next_file_number += 1;
            let built = sst_writer::write_sst_with_sync(
                &self.dir,
                sst_num,
                cf_id,
                cf_name,
                &[],
                range_dels,
                0,
                self.sync_on_flush,
            )?;
            return Ok(vec![SstFileMeta {
                number: built.file_number,
                level: 1,
                file_size: built.file_size,
                smallest: built.smallest,
                largest: built.largest,
                smallest_seqno: built.smallest_seqno,
                largest_seqno: built.largest_seqno,
                oldest_blob_file_number: built.oldest_blob_file_number,
                epoch_number: epoch,
            }]);
        }

        let mut metas = Vec::new();
        let mut start = 0usize;
        let mut shard_bytes = 0usize;
        let mut barrier_idx = unselected_l1_starts
            .partition_point(|b| b.as_slice() <= entries[0].0.user_key.as_slice());

        for i in 0..entries.len() {
            let entry_bytes = entries[i].0.user_key.len() + 8 + entries[i].1.len();
            if i > start && entries[i].0.user_key != entries[i - 1].0.user_key {
                let crossed_barrier = unselected_l1_starts
                    .get(barrier_idx)
                    .is_some_and(|b| b.as_slice() < entries[i].0.user_key.as_slice());
                if shard_bytes >= self.target_sst_bytes || crossed_barrier {
                    metas.push(self.emit_l1_shard(
                        cf_id,
                        cf_name,
                        epoch,
                        &entries[start..i],
                        range_dels,
                    )?);
                    start = i;
                    shard_bytes = 0;
                    while unselected_l1_starts
                        .get(barrier_idx)
                        .is_some_and(|b| b.as_slice() <= entries[start].0.user_key.as_slice())
                    {
                        barrier_idx += 1;
                    }
                }
            }
            shard_bytes += entry_bytes;
        }
        metas.push(self.emit_l1_shard(cf_id, cf_name, epoch, &entries[start..], range_dels)?);
        Ok(metas)
    }

    fn emit_l1_shard(
        &mut self,
        cf_id: u32,
        cf_name: &str,
        epoch: u64,
        shard: &[(InternalKey, Vec<u8>)],
        range_dels: &[RangeTombstone],
    ) -> Result<SstFileMeta> {
        let mut oldest_blob = u64::MAX;
        for (ik, raw) in shard {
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
        let shard_lo = shard.first().unwrap().0.user_key.as_slice();
        let shard_hi = shard.last().unwrap().0.user_key.as_slice();
        let shard_rdels: Vec<RangeTombstone> = range_dels
            .iter()
            .filter(|rd| rd.end.as_slice() >= shard_lo && rd.start.as_slice() <= shard_hi)
            .cloned()
            .collect();
        let sst_num = self.next_file_number;
        self.next_file_number += 1;
        let built = sst_writer::write_sst_with_sync(
            &self.dir,
            sst_num,
            cf_id,
            cf_name,
            shard,
            &shard_rdels,
            oldest_blob,
            self.sync_on_flush,
        )?;
        Ok(SstFileMeta {
            number: built.file_number,
            level: 1,
            file_size: built.file_size,
            smallest: built.smallest,
            largest: built.largest,
            smallest_seqno: built.smallest_seqno,
            largest_seqno: built.largest_seqno,
            oldest_blob_file_number: built.oldest_blob_file_number,
            epoch_number: epoch,
        })
    }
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
                        let blob_file_num = *next_file_number;
                        *next_file_number += 1;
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

    let sst_num = *next_file_number;
    *next_file_number += 1;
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

fn in_bounds(key: &[u8], lower: Option<&[u8]>, upper: Option<&[u8]>) -> bool {
    if let Some(lo) = lower
        && key < lo
    {
        return false;
    }
    if let Some(hi) = upper
        && key >= hi
    {
        return false;
    }
    true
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

fn try_lock_exclusive(file: &File) -> Result<()> {
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;

        // Rust's std `File::try_lock` stubs out 32-bit Android (`armv7-linux-androideabi`)
        // with `Unsupported`; calling Bionic's `flock(2)` directly works on all Android ABIs.
        const LOCK_EX: i32 = 2;
        const LOCK_NB: i32 = 4;
        unsafe extern "C" {
            fn flock(fd: i32, operation: i32) -> i32;
        }
        loop {
            // SAFETY: `file` owns a valid open file descriptor for the duration of this call.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => {
                    return Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "LOCK is already held by another process",
                    )));
                }
                _ => return Err(Error::Io(err)),
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        match file.try_lock() {
            Ok(()) => Ok(()),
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
        let mut db = Db::open_rw(dir.path(), &["default"]).expect("open");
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
}
