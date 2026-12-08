//! Gate G7 durability fault-injection tests for TinyRocks.
//!
//! Covers:
//! - rust-storage #1: sync ordering (blob/SST data -> dir sync -> MANIFEST sync -> dir sync -> unlink)
//!   and surfacing `sync_dir` / `sync_data` / `rename` errors.
//! - rust-storage #2: failed WAL sync must keep the WAL writer installed and poison writes until reopen.
//! - rust-storage #4: mid-MANIFEST CRC mismatch returns `Error::Corruption` without truncating
//!   the MANIFEST or deleting files; non-tear WAL corruption uses RocksDB `POINT_IN_TIME` recovery
//!   (stops at the first bad record, reports it, flushes recovered state, advances MANIFEST
//!   `log_number` past the corrupt and later WALs, and never deletes SST files).
//! - rust-storage N1: failed/short MANIFEST append must roll back torn bytes and poison writes so no
//!   later edit can ever be appended after a torn record.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use tinyrocks::fault_injection::{FaultAction, IoEvent, IoOp, IoTarget, install_hook};
use tinyrocks::log::{BLOCK_SIZE, HEADER_SIZE};
use tinyrocks::{Db, Error, WriteBatch};

const CF: &str = "corestore";

fn write_and_sync_wal(db: &mut Db, cf: u32, pairs: &[(&[u8], &[u8])]) {
    let mut batch = WriteBatch::default();
    for (k, v) in pairs {
        batch.put_cf(cf, k, v);
    }
    db.write_batch(&batch, false).expect("write_batch");
    db.flush_wal(true).expect("flush_wal");
}

fn list_ext(dir: &Path, ext: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            if p.extension().is_some_and(|x| x == ext) {
                p.file_name().and_then(|n| n.to_str()).map(str::to_string)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

/// Finds the byte offset of the `nth` (0-indexed) physical log record in a 32 KiB block-framed log.
fn nth_record_offset(data: &[u8], nth: usize) -> (usize, usize) {
    let mut offset = 0usize;
    let mut seen = 0usize;
    while offset < data.len() {
        let block_rem = BLOCK_SIZE - (offset % BLOCK_SIZE);
        if block_rem < HEADER_SIZE {
            offset += block_rem;
            continue;
        }
        assert!(offset + HEADER_SIZE <= data.len(), "truncated header");
        let len = u16::from_le_bytes(data[offset + 4..offset + 6].try_into().unwrap()) as usize;
        let total = HEADER_SIZE + len;
        if seen == nth {
            return (offset, total);
        }
        offset += total;
        seen += 1;
    }
    panic!("log had only {seen} records, wanted index {nth}");
}

/// Simulates power-loss filesystem durability by tracking which files have durable data
/// (`SyncData`) and durable directory entries (`SyncDir`), while allowing `RemoveFile`
/// to take effect immediately on the crash image.
struct PowerLossModel {
    db_dir: PathBuf,
    durable_files: BTreeMap<String, Vec<u8>>,
    pending_dir_entries: HashSet<String>,
    durable_dir_entries: HashSet<String>,
    snapshots: Vec<(String, BTreeMap<String, Vec<u8>>)>,
}

impl PowerLossModel {
    fn new(db_dir: &Path) -> Self {
        let mut model = Self {
            db_dir: db_dir.to_path_buf(),
            durable_files: BTreeMap::new(),
            pending_dir_entries: HashSet::new(),
            durable_dir_entries: HashSet::new(),
            snapshots: Vec::new(),
        };
        model.seed_existing_durable();
        model
    }

    fn seed_existing_durable(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.db_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && name != "LOCK"
                    && let Ok(bytes) = fs::read(&path)
                {
                    self.durable_dir_entries.insert(name.to_string());
                    self.durable_files.insert(name.to_string(), bytes);
                }
            }
        }
    }

    fn scan_new_entries(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.db_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file()
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && name != "LOCK"
                    && !self.durable_dir_entries.contains(name)
                {
                    self.pending_dir_entries.insert(name.to_string());
                }
            }
        }
    }

    fn on_event(&mut self, ev: &IoEvent) {
        self.scan_new_entries();
        let name = ev
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string);

        match ev.op {
            IoOp::SyncData => {
                if let Some(fname) = name
                    && let Ok(bytes) = fs::read(&ev.path)
                {
                    self.durable_files.insert(fname.clone(), bytes);
                    if ev.target == IoTarget::Manifest {
                        self.capture_snapshot(&format!("after_manifest_sync:{fname}"));
                    }
                }
            }
            IoOp::SyncDir => {
                for fname in self.pending_dir_entries.drain() {
                    self.durable_dir_entries.insert(fname);
                }
            }
            IoOp::Rename => {
                // `CURRENT.tmp` -> `CURRENT` is durable once `SyncDir` runs.
                if let Some(fname) = name {
                    if let Ok(bytes) = fs::read(self.db_dir.join("CURRENT.tmp")) {
                        self.durable_files.insert(fname.clone(), bytes);
                    }
                    self.pending_dir_entries.insert(fname);
                }
            }
            IoOp::RemoveFile => {
                // A power loss right after unlink can persist the unlink while dropping
                // any unsynced replacement data or unsynced replacement directory entries.
                if let Some(fname) = name {
                    self.durable_dir_entries.remove(&fname);
                    self.pending_dir_entries.remove(&fname);
                    self.durable_files.remove(&fname);
                    self.capture_snapshot(&format!("after_unlink:{fname}"));
                }
            }
            IoOp::Write | IoOp::SetLen => {}
        }
    }

    fn capture_snapshot(&mut self, label: &str) {
        let mut image = BTreeMap::new();
        for fname in &self.durable_dir_entries {
            if let Some(bytes) = self.durable_files.get(fname) {
                image.insert(fname.clone(), bytes.clone());
            }
        }
        self.snapshots.push((label.to_string(), image));
    }
}

fn materialize_and_verify(
    image: &BTreeMap<String, Vec<u8>>,
    label: &str,
    expected: &[(&[u8], &[u8])],
) {
    let crash_dir = tempfile::tempdir().expect("crash tempdir");
    for (fname, bytes) in image {
        fs::write(crash_dir.path().join(fname), bytes).expect("write crash file");
    }
    let db = Db::open_rw(crash_dir.path(), &[CF])
        .unwrap_or_else(|e| panic!("reopen failed on crash image {label}: {e}"));
    for (k, v) in expected {
        let got = db
            .get_cf(CF, k)
            .unwrap_or_else(|e| panic!("get_cf failed on crash image {label}: {e}"));
        assert_eq!(
            got.as_deref(),
            Some(*v),
            "crash image {label} lost acknowledged key {:?}",
            String::from_utf8_lossy(k)
        );
    }
}

#[test]
fn bug1_flush_syncs_outputs_and_dir_before_manifest_and_manifest_before_unlink() {
    let dir = tempfile::tempdir().expect("tempdir");
    let blob_val = vec![0xABu8; 8192];
    let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
    let cf = db.cf_id(CF).expect("cf_id");
    write_and_sync_wal(
        &mut db,
        cf,
        &[(b"small/1", b"val-1"), (b"blob/1", blob_val.as_slice())],
    );

    let events: Rc<RefCell<Vec<IoEvent>>> = Rc::new(RefCell::new(Vec::new()));
    {
        let evs = Rc::clone(&events);
        let _guard = install_hook(move |ev| {
            evs.borrow_mut().push(ev.clone());
            FaultAction::Continue
        });
        db.flush_cf(CF).expect("flush_cf");
    }

    let evs = events.borrow();
    let idx_blob_sync = evs
        .iter()
        .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Blob)
        .expect("flush_cf must sync_data new blob file");
    let idx_sst_sync = evs
        .iter()
        .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Sst)
        .expect("flush_cf must sync_data new SST file");
    let idx_wal_sync = evs
        .iter()
        .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Wal)
        .expect("flush_cf must sync_data outgoing WAL before rotation/MANIFEST write");
    let idx_manifest_write = evs
        .iter()
        .position(|e| e.op == IoOp::Write && e.target == IoTarget::Manifest)
        .expect("flush_cf must write MANIFEST edit");
    let idx_pre_manifest_dir_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| *i > idx_wal_sync && *i < idx_manifest_write && e.op == IoOp::SyncDir)
        .map(|(i, _)| i)
        .expect("flush_cf must sync_dir after new SST/blob/WAL creation and BEFORE MANIFEST write");
    let idx_manifest_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| {
            *i > idx_manifest_write && e.op == IoOp::SyncData && e.target == IoTarget::Manifest
        })
        .map(|(i, _)| i)
        .expect("flush_cf must sync_data MANIFEST");
    let idx_post_manifest_dir_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| *i > idx_manifest_sync && e.op == IoOp::SyncDir)
        .map(|(i, _)| i)
        .expect("flush_cf must sync_dir after MANIFEST sync");
    let idx_wal_unlink = evs
        .iter()
        .position(|e| e.op == IoOp::RemoveFile && e.target == IoTarget::Wal)
        .expect("flush_cf must unlink obsolete WAL after durable publish");

    assert!(idx_blob_sync < idx_pre_manifest_dir_sync);
    assert!(idx_sst_sync < idx_pre_manifest_dir_sync);
    assert!(idx_wal_sync < idx_pre_manifest_dir_sync);
    assert!(idx_pre_manifest_dir_sync < idx_manifest_write);
    assert!(idx_manifest_write < idx_manifest_sync);
    assert!(idx_manifest_sync < idx_post_manifest_dir_sync);
    assert!(idx_post_manifest_dir_sync < idx_wal_unlink);
}

#[test]
fn bug1_flush_fault_at_every_sync_and_write_boundary_preserves_old_wal() {
    let blob_val = vec![0xCDu8; 8192];
    let fault_steps: &[(IoOp, IoTarget, usize, &str)] = &[
        (IoOp::Write, IoTarget::Blob, 1, "blob_write"),
        (IoOp::SyncData, IoTarget::Blob, 1, "blob_sync"),
        (IoOp::Write, IoTarget::Sst, 1, "sst_write"),
        (IoOp::SyncData, IoTarget::Sst, 1, "sst_sync"),
        (IoOp::SyncData, IoTarget::Wal, 1, "outgoing_wal_sync"),
        (IoOp::SyncDir, IoTarget::Dir, 1, "pre_manifest_dir_sync"),
        (IoOp::Write, IoTarget::Manifest, 1, "manifest_write"),
        (IoOp::SyncData, IoTarget::Manifest, 1, "manifest_sync"),
        (IoOp::SyncDir, IoTarget::Dir, 2, "post_manifest_dir_sync"),
    ];

    for &(fail_op, fail_target, nth, label) in fault_steps {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");
        write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1"), (b"b1", blob_val.as_slice())]);

        let wals_before = list_ext(dir.path(), "log");
        assert!(!wals_before.is_empty());

        let unlinked_wal = Rc::new(RefCell::new(false));
        let seen = Rc::new(RefCell::new(0usize));
        let flush_res = {
            let unlinked = Rc::clone(&unlinked_wal);
            let seen_c = Rc::clone(&seen);
            let _guard = install_hook(move |ev| {
                if ev.op == IoOp::RemoveFile && ev.target == IoTarget::Wal {
                    *unlinked.borrow_mut() = true;
                }
                if ev.op == fail_op && ev.target == fail_target {
                    let mut count = seen_c.borrow_mut();
                    *count += 1;
                    if *count == nth {
                        return FaultAction::Fail(ErrorKind::Other);
                    }
                }
                FaultAction::Continue
            });
            db.flush_cf(CF)
        };

        assert!(
            flush_res.is_err(),
            "fault step {label} ({fail_op:?} on {fail_target:?} #{nth}) must fail flush_cf"
        );
        assert!(
            !*unlinked_wal.borrow(),
            "fault step {label} must NEVER unlink the old WAL"
        );
        drop(db);

        let reopened = Db::open_rw(dir.path(), &[CF])
            .unwrap_or_else(|e| panic!("reopen after fault step {label} failed: {e}"));
        assert_eq!(
            reopened.get_cf(CF, b"k1").expect("get k1").as_deref(),
            Some(b"v1".as_slice()),
            "fault step {label} lost small key"
        );
        assert_eq!(
            reopened.get_cf(CF, b"b1").expect("get b1").as_deref(),
            Some(blob_val.as_slice()),
            "fault step {label} lost blob key"
        );
    }
}

#[test]
fn bug1_compaction_syncs_outputs_and_dir_before_manifest_and_unlinks_after() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
    let cf = db.cf_id(CF).expect("cf_id");

    // Flush 3 batches with blobs, then delete half to force blob relocation on compact_cf.
    let v_keep = vec![0x33u8; 8192];
    let v_drop = vec![0x44u8; 8192];
    write_and_sync_wal(
        &mut db,
        cf,
        &[
            (b"keep/0", v_keep.as_slice()),
            (b"drop/0", v_drop.as_slice()),
        ],
    );
    db.flush_cf(CF).expect("flush 1");
    write_and_sync_wal(&mut db, cf, &[(b"keep/1", b"small-1")]);
    db.flush_cf(CF).expect("flush 2");

    let mut del = WriteBatch::default();
    del.delete_cf(cf, b"drop/0");
    db.write_batch(&del, false).expect("del");
    db.flush_cf(CF).expect("flush 3");

    // 1. Verify sync ordering on clean compact_cf(true).
    let events: Rc<RefCell<Vec<IoEvent>>> = Rc::new(RefCell::new(Vec::new()));
    {
        let evs = Rc::clone(&events);
        let _guard = install_hook(move |ev| {
            evs.borrow_mut().push(ev.clone());
            FaultAction::Continue
        });
        db.compact_cf(CF, true).expect("compact_cf");
    }

    let evs = events.borrow();
    let idx_blob_sync = evs
        .iter()
        .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Blob)
        .expect("compact_cf must sync_data relocated blob");
    let idx_sst_sync = evs
        .iter()
        .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Sst)
        .expect("compact_cf must sync_data compacted SST");
    let idx_manifest_write = evs
        .iter()
        .position(|e| e.op == IoOp::Write && e.target == IoTarget::Manifest)
        .expect("compact_cf must write MANIFEST");
    let idx_pre_dir_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| *i > idx_sst_sync && *i < idx_manifest_write && e.op == IoOp::SyncDir)
        .map(|(i, _)| i)
        .expect("compact_cf must sync_dir before MANIFEST write");
    let idx_manifest_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| {
            *i > idx_manifest_write && e.op == IoOp::SyncData && e.target == IoTarget::Manifest
        })
        .map(|(i, _)| i)
        .expect("compact_cf must sync_data MANIFEST");
    let idx_post_dir_sync = evs
        .iter()
        .enumerate()
        .find(|(i, e)| *i > idx_manifest_sync && e.op == IoOp::SyncDir)
        .map(|(i, _)| i)
        .expect("compact_cf must sync_dir after MANIFEST sync");
    let first_unlink = evs
        .iter()
        .position(|e| {
            e.op == IoOp::RemoveFile && matches!(e.target, IoTarget::Sst | IoTarget::Blob)
        })
        .expect("compact_cf must unlink obsolete SST/blob after manifest sync");

    assert!(idx_blob_sync < idx_pre_dir_sync);
    assert!(idx_sst_sync < idx_pre_dir_sync);
    assert!(idx_pre_dir_sync < idx_manifest_write);
    assert!(idx_manifest_write < idx_manifest_sync);
    assert!(idx_manifest_sync < idx_post_dir_sync);
    assert!(idx_post_dir_sync < first_unlink);

    // 2. Verify fault during compact_cf SyncDir prevents unlinking old SSTs/blobs and preserves data.
    write_and_sync_wal(&mut db, cf, &[(b"keep/2", b"small-2")]);
    db.flush_cf(CF).expect("flush 4");

    let unlinked_any = Rc::new(RefCell::new(false));
    let compact_res = {
        let unlinked = Rc::clone(&unlinked_any);
        let _guard = install_hook(move |ev| {
            if ev.op == IoOp::RemoveFile {
                *unlinked.borrow_mut() = true;
            }
            if ev.op == IoOp::SyncDir {
                return FaultAction::Fail(ErrorKind::Other);
            }
            FaultAction::Continue
        });
        db.compact_cf(CF, true)
    };
    assert!(
        compact_res.is_err(),
        "compact_cf must surface SyncDir error"
    );
    assert!(
        !*unlinked_any.borrow(),
        "compact_cf must not unlink inputs after SyncDir failure"
    );
    drop(db);

    let reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen after failed compact");
    assert_eq!(
        reopened.get_cf(CF, b"keep/0").expect("get").as_deref(),
        Some(v_keep.as_slice())
    );
    assert_eq!(
        reopened.get_cf(CF, b"keep/1").expect("get").as_deref(),
        Some(b"small-1".as_slice())
    );
    assert_eq!(
        reopened.get_cf(CF, b"keep/2").expect("get").as_deref(),
        Some(b"small-2".as_slice())
    );
}

#[test]
fn bug1_create_manifest_rename_and_dir_sync_faults_are_surfaced() {
    let faults = [
        (IoOp::Write, IoTarget::CurrentTmp, "current_tmp_write"),
        (IoOp::SyncData, IoTarget::CurrentTmp, "current_tmp_sync"),
        (IoOp::Rename, IoTarget::Current, "current_rename"),
        (IoOp::SyncDir, IoTarget::Dir, "dir_sync"),
    ];
    for (op, target, label) in faults {
        let dir = tempfile::tempdir().expect("tempdir");
        let res = {
            let _guard = install_hook(move |ev| {
                if ev.op == op && ev.target == target {
                    return FaultAction::Fail(ErrorKind::Other);
                }
                FaultAction::Continue
            });
            Db::open_rw(dir.path(), &[CF])
        };
        assert!(
            res.is_err(),
            "Db::open_rw must surface injected fault {label} ({op:?} on {target:?})"
        );
    }
}

#[test]
fn bug2_failed_wal_sync_does_not_disable_wal_and_poisons_writes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
    let cf = db.cf_id(CF).expect("cf_id");

    // 1. Committed durable write.
    write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1")]);

    // 2. Write k2, then fail flush_wal(true) on WAL sync_data.
    let mut b2 = WriteBatch::default();
    b2.put_cf(cf, b"k2", b"v2");
    db.write_batch(&b2, false).expect("write k2");

    let sync_res = {
        let _guard = install_hook(|ev| {
            if ev.op == IoOp::SyncData && ev.target == IoTarget::Wal {
                return FaultAction::Fail(ErrorKind::Other);
            }
            FaultAction::Continue
        });
        db.flush_wal(true)
    };
    assert!(
        sync_res.is_err(),
        "injected WAL sync failure must return Err"
    );

    // 3. With the fault cleared, a second flush_wal(true) MUST NOT silently return Ok(()),
    //    and a subsequent write_batch MUST NOT succeed without a WAL.
    assert!(
        db.flush_wal(true).is_err(),
        "second flush_wal(true) after failed WAL sync must still fail until reopen"
    );
    let mut b3 = WriteBatch::default();
    b3.put_cf(cf, b"k3", b"v3");
    assert!(
        db.write_batch(&b3, false).is_err(),
        "write_batch after failed WAL sync must fail rather than silently skipping WAL"
    );
    drop(db);

    // 4. Reopen clears the poison and recovers all previously written WAL records.
    let mut reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen");
    assert_eq!(
        reopened.get_cf(CF, b"k1").expect("k1").as_deref(),
        Some(b"v1".as_slice())
    );
    assert_eq!(
        reopened.get_cf(CF, b"k2").expect("k2").as_deref(),
        Some(b"v2".as_slice())
    );
    assert_eq!(reopened.get_cf(CF, b"k3").expect("k3"), None);

    // 5. Fresh writes on the reopened DB work and survive another reopen.
    let cf = reopened.cf_id(CF).expect("cf");
    write_and_sync_wal(&mut reopened, cf, &[(b"k4", b"v4")]);
    drop(reopened);

    let final_db = Db::open_rw(dir.path(), &[CF]).expect("reopen 2");
    assert_eq!(
        final_db.get_cf(CF, b"k4").expect("k4").as_deref(),
        Some(b"v4".as_slice())
    );
}

#[test]
fn bug4_mid_manifest_crc_corruption_errors_and_preserves_sst_and_blob_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");
        for i in 0u8..3 {
            let key = format!("batch/{i}");
            let blob_key = format!("blob/{i}");
            let blob_val = vec![0x10 + i; 8192];
            write_and_sync_wal(
                &mut db,
                cf,
                &[
                    (key.as_bytes(), format!("val-{i}").as_bytes()),
                    (blob_key.as_bytes(), blob_val.as_slice()),
                ],
            );
            db.flush_cf(CF).expect("flush");
        }
    }

    let manifest_name = fs::read_to_string(dir.path().join("CURRENT"))
        .expect("CURRENT")
        .trim()
        .to_string();
    let manifest_path = dir.path().join(&manifest_name);
    let mut manifest_bytes = fs::read(&manifest_path).expect("read manifest");

    // Records 0 and 1 are the initial CF edits; record 2 is flush 0, record 3 is flush 1,
    // record 4 is flush 2. Corrupt 1 payload byte in record 2 while leaving records 3 and 4 valid.
    let (rec2_off, rec2_len) = nth_record_offset(&manifest_bytes, 2);
    assert!(
        rec2_off + rec2_len < manifest_bytes.len(),
        "expected valid records after record 2"
    );
    manifest_bytes[rec2_off + HEADER_SIZE] ^= 0xff;
    fs::write(&manifest_path, &manifest_bytes).expect("write corrupt manifest");

    let manifest_len_before = manifest_bytes.len() as u64;
    let ssts_before = list_ext(dir.path(), "sst");
    let blobs_before = list_ext(dir.path(), "blob");
    assert_eq!(ssts_before.len(), 3);
    assert_eq!(blobs_before.len(), 3);

    let err = match Db::open_rw(dir.path(), &[CF]) {
        Ok(_) => panic!("open_rw must fail on mid-MANIFEST CRC mismatch"),
        Err(err) => err,
    };
    assert!(
        matches!(err, Error::Corruption(_)),
        "expected Error::Corruption, got {err:?}"
    );
    assert_eq!(
        fs::metadata(&manifest_path).expect("stat").len(),
        manifest_len_before,
        "MANIFEST must NOT be truncated on mid-file corruption"
    );
    assert_eq!(
        list_ext(dir.path(), "sst"),
        ssts_before,
        "SST files named by later MANIFEST edits must NOT be deleted"
    );
    assert_eq!(
        list_ext(dir.path(), "blob"),
        blobs_before,
        "blob files named by later MANIFEST edits must NOT be deleted"
    );
}

#[test]
fn bug4_eof_torn_manifest_tail_reopens_cleanly_while_bad_crc_fails() {
    // 1. Crash during a manifest append leaving the final record cut off at EOF
    //    (both a short header and a short payload): open MUST succeed and keep every
    //    acknowledged edit.
    for (label, torn_suffix) in [
        ("short_header", &[0x12u8, 0x34, 0x56, 0x78][..]),
        (
            "short_payload",
            &[0x12u8, 0x34, 0x56, 0x78, 0x20, 0x00, 0x01, 0xaa, 0xbb][..],
        ),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
            let cf = db.cf_id(CF).expect("cf_id");
            write_and_sync_wal(&mut db, cf, &[(b"ack/1", b"val-1")]);
            db.flush_cf(CF).expect("flush 1");
            write_and_sync_wal(&mut db, cf, &[(b"ack/2", b"val-2")]);
            db.flush_cf(CF).expect("flush 2");
        }

        let manifest_name = fs::read_to_string(dir.path().join("CURRENT"))
            .expect("CURRENT")
            .trim()
            .to_string();
        let manifest_path = dir.path().join(&manifest_name);
        fs::OpenOptions::new()
            .append(true)
            .open(&manifest_path)
            .expect("open manifest")
            .write_all(torn_suffix)
            .expect("append torn tail");

        let mut reopened = Db::open_rw(dir.path(), &[CF])
            .unwrap_or_else(|e| panic!("EOF torn manifest ({label}) must reopen cleanly: {e}"));
        assert_eq!(
            reopened.get_cf(CF, b"ack/1").expect("ack/1").as_deref(),
            Some(b"val-1".as_slice()),
            "EOF torn manifest ({label}) lost ack/1"
        );
        assert_eq!(
            reopened.get_cf(CF, b"ack/2").expect("ack/2").as_deref(),
            Some(b"val-2".as_slice()),
            "EOF torn manifest ({label}) lost ack/2"
        );

        // Second cycle: write and flush one more acknowledged edit, then reopen again.
        // Without torn-tail repair on the first reopen, this edit would sit after the
        // torn bytes and fail the second open as corruption.
        let cf = reopened.cf_id(CF).expect("cf_id after reopen");
        write_and_sync_wal(&mut reopened, cf, &[(b"ack/3", b"val-3")]);
        reopened.flush_cf(CF).expect("flush 3 after repair");
        drop(reopened);

        let reopened2 = Db::open_rw(dir.path(), &[CF]).unwrap_or_else(|e| {
            panic!("second reopen after torn-tail repair ({label}) must succeed: {e}")
        });
        assert_eq!(
            reopened2.get_cf(CF, b"ack/1").expect("ack/1").as_deref(),
            Some(b"val-1".as_slice())
        );
        assert_eq!(
            reopened2.get_cf(CF, b"ack/2").expect("ack/2").as_deref(),
            Some(b"val-2".as_slice())
        );
        assert_eq!(
            reopened2.get_cf(CF, b"ack/3").expect("ack/3").as_deref(),
            Some(b"val-3".as_slice())
        );
    }

    // 2. Matching corruption case: complete final record with bad CRC MUST fail open
    //    and delete nothing.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
            let cf = db.cf_id(CF).expect("cf_id");
            write_and_sync_wal(&mut db, cf, &[(b"ack/1", b"val-1")]);
            db.flush_cf(CF).expect("flush 1");
            write_and_sync_wal(&mut db, cf, &[(b"ack/2", b"val-2")]);
            db.flush_cf(CF).expect("flush 2");
        }

        let manifest_name = fs::read_to_string(dir.path().join("CURRENT"))
            .expect("CURRENT")
            .trim()
            .to_string();
        let manifest_path = dir.path().join(&manifest_name);
        let mut manifest_bytes = fs::read(&manifest_path).expect("read manifest");
        // Flip a byte in the last complete record (flush 2).
        let last_idx = manifest_bytes.len() - 1;
        manifest_bytes[last_idx] ^= 0xff;
        fs::write(&manifest_path, &manifest_bytes).expect("write corrupt manifest");

        let len_before = manifest_bytes.len() as u64;
        let ssts_before = list_ext(dir.path(), "sst");
        assert_eq!(ssts_before.len(), 2);

        let err = match Db::open_rw(dir.path(), &[CF]) {
            Ok(_) => panic!("complete manifest record with bad CRC must fail open"),
            Err(err) => err,
        };
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Error::Corruption, got {err:?}"
        );
        assert_eq!(
            fs::metadata(&manifest_path).expect("stat").len(),
            len_before,
            "MANIFEST must not be truncated on CRC corruption"
        );
        assert_eq!(
            list_ext(dir.path(), "sst"),
            ssts_before,
            "SST files must not be deleted on manifest CRC corruption"
        );
    }
}

#[test]
fn bug4_wal_corruption_uses_point_in_time_recovery_and_preserves_ssts() {
    // Part A: 3 WAL records in one file, bad CRC in record 2, valid record 3 after it.
    // RocksDB POINT_IN_TIME recovery stops at record 2, reports the corruption, keeps k1 and
    // all SSTs (deleting zero SSTs), advances MANIFEST log_number past the corrupt WAL, and
    // allows subsequent writes and clean reopens.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
            let cf = db.cf_id(CF).expect("cf_id");
            write_and_sync_wal(&mut db, cf, &[(b"sst/0", b"sst-val")]);
            db.flush_cf(CF).expect("flush sst");

            for i in 1..=3 {
                let mut b = WriteBatch::default();
                b.put_cf(cf, format!("k{i}").as_bytes(), format!("v{i}").as_bytes());
                db.write_batch(&b, false).expect("write");
            }
            db.flush_wal(true).expect("sync wal");
        }

        // Plant an extra unreferenced SST to verify WAL corruption recovery never deletes any SST.
        let sentinel_sst = "999999.sst".to_string();
        fs::write(dir.path().join(&sentinel_sst), b"sentinel").expect("write sentinel sst");
        let ssts_before: HashSet<String> = list_ext(dir.path(), "sst").into_iter().collect();
        assert!(ssts_before.len() >= 2);

        let wals_before = list_ext(dir.path(), "log");
        let corrupt_wal_name = wals_before.last().expect("wal").clone();
        let wal_path = dir.path().join(&corrupt_wal_name);
        let mut wal_bytes = fs::read(&wal_path).expect("read wal");
        let (rec1_off, rec1_len) = nth_record_offset(&wal_bytes, 1);
        assert!(rec1_off + rec1_len < wal_bytes.len());
        wal_bytes[rec1_off + HEADER_SIZE] ^= 0xff;
        fs::write(&wal_path, &wal_bytes).expect("write corrupt wal");

        // Read-only open succeeds with point-in-time prefix and leaves disk untouched.
        {
            let ro = Db::open_read_only(dir.path()).expect("read-only point-in-time open");
            assert!(
                ro.wal_recovery_corruption().is_some(),
                "read-only open must report WAL corruption"
            );
            assert_eq!(
                ro.get_cf(CF, b"sst/0").expect("sst/0").as_deref(),
                Some(b"sst-val".as_slice())
            );
            assert_eq!(
                ro.get_cf(CF, b"k1").expect("k1").as_deref(),
                Some(b"v1".as_slice())
            );
            assert_eq!(ro.get_cf(CF, b"k2").expect("k2"), None);
            assert_eq!(ro.get_cf(CF, b"k3").expect("k3"), None);
            assert!(wal_path.exists(), "read-only open must not remove WAL");
        }

        // Writable open succeeds, reports corruption, preserves every pre-existing SST, flushes
        // recovered k1 durably, advances MANIFEST log_number past the corrupt WAL, and retires it.
        {
            let mut db = Db::open_rw(dir.path(), &[CF]).expect("writable point-in-time open");
            assert!(
                db.wal_recovery_corruption().is_some(),
                "writable open must report WAL corruption"
            );
            assert_eq!(
                db.get_cf(CF, b"sst/0").expect("sst/0").as_deref(),
                Some(b"sst-val".as_slice())
            );
            assert_eq!(
                db.get_cf(CF, b"k1").expect("k1").as_deref(),
                Some(b"v1".as_slice())
            );
            assert_eq!(
                db.get_cf(CF, b"k2").expect("k2"),
                None,
                "corrupt record k2 must not be recovered"
            );
            assert_eq!(
                db.get_cf(CF, b"k3").expect("k3"),
                None,
                "record k3 after corrupt record k2 must not be recovered"
            );

            let ssts_after: HashSet<String> = list_ext(dir.path(), "sst").into_iter().collect();
            for sst in &ssts_before {
                assert!(
                    ssts_after.contains(sst),
                    "WAL corruption recovery must never delete SST {sst}"
                );
            }
            assert!(
                !wal_path.exists(),
                "corrupt WAL {corrupt_wal_name} must be retired after moving MANIFEST log_number past it"
            );

            // Store accepts new writes after point-in-time recovery.
            let cf = db.cf_id(CF).expect("cf_id");
            write_and_sync_wal(&mut db, cf, &[(b"k4", b"v4")]);
        }

        // Second reopen sees no WAL corruption and retains sst/0, k1, and k4.
        let db2 = Db::open_rw(dir.path(), &[CF]).expect("second reopen after recovery");
        assert!(
            db2.wal_recovery_corruption().is_none(),
            "second reopen must not replay the retired corrupt WAL"
        );
        assert_eq!(
            db2.get_cf(CF, b"sst/0").expect("sst/0").as_deref(),
            Some(b"sst-val".as_slice())
        );
        assert_eq!(
            db2.get_cf(CF, b"k1").expect("k1").as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(db2.get_cf(CF, b"k2").expect("k2"), None);
        assert_eq!(db2.get_cf(CF, b"k3").expect("k3"), None);
        assert_eq!(
            db2.get_cf(CF, b"k4").expect("k4").as_deref(),
            Some(b"v4".as_slice())
        );
    }

    // Part B: Two live WAL files; older (non-newest) WAL has a truncated tail -> point-in-time
    // recovery stops at the older WAL's fault, skips the newer WAL (no timeline hole), reports
    // corruption, preserves all SSTs, moves MANIFEST log_number past both WALs, and retires them.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        {
            let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
            let default_cf = db.cf_id("default").expect("default cf");
            let corestore_cf = db.cf_id(CF).expect("corestore cf");

            // Write to default CF (stays unflushed in WAL #1) and corestore CF.
            let mut b1 = WriteBatch::default();
            b1.put_cf(default_cf, b"def/1", b"v1");
            b1.put_cf(corestore_cf, b"cs/1", b"c1");
            db.write_batch(&b1, false).expect("write b1");
            // Flushing only corestore rotates to WAL #2 while keeping WAL #1 live for default CF.
            db.flush_cf(CF).expect("flush corestore");

            let mut b2 = WriteBatch::default();
            b2.put_cf(default_cf, b"def/2", b"v2");
            db.write_batch(&b2, false).expect("write b2");
            db.flush_wal(true).expect("sync wal 2");
        }

        let ssts_before: HashSet<String> = list_ext(dir.path(), "sst").into_iter().collect();
        let wals = list_ext(dir.path(), "log");
        assert!(
            wals.len() >= 2,
            "expected at least 2 live WAL files, got {wals:?}"
        );
        let older_wal = dir.path().join(&wals[0]);
        fs::OpenOptions::new()
            .append(true)
            .open(&older_wal)
            .expect("open older wal")
            .write_all(&[0xde, 0xad, 0xbe, 0xef, 0x20, 0x00, 0x01, 0x99, 0x88])
            .expect("append torn bytes to older wal");

        {
            let mut db = Db::open_rw(dir.path(), &[CF])
                .expect("point-in-time recovery on truncated older WAL must succeed");
            assert!(
                db.wal_recovery_corruption().is_some(),
                "truncated older WAL must be reported as WAL corruption"
            );
            assert_eq!(
                db.get_cf(CF, b"cs/1").expect("cs/1").as_deref(),
                Some(b"c1".as_slice())
            );
            assert_eq!(
                db.get_cf("default", b"def/1").expect("def/1").as_deref(),
                Some(b"v1".as_slice())
            );
            assert_eq!(
                db.get_cf("default", b"def/2").expect("def/2"),
                None,
                "newer WAL after a corrupt older WAL must be skipped to preserve point-in-time order"
            );
            let ssts_after: HashSet<String> = list_ext(dir.path(), "sst").into_iter().collect();
            for sst in &ssts_before {
                assert!(
                    ssts_after.contains(sst),
                    "WAL recovery must never delete existing SST {sst}"
                );
            }
            for old_wal in &wals {
                assert!(
                    !dir.path().join(old_wal).exists(),
                    "corrupt and subsequent WAL {old_wal} must be retired after MANIFEST advances"
                );
            }

            let default_cf = db.cf_id("default").expect("default cf");
            write_and_sync_wal(&mut db, default_cf, &[(b"def/3", b"v3")]);
        }

        let db2 = Db::open_rw(dir.path(), &[CF]).expect("second reopen");
        assert!(db2.wal_recovery_corruption().is_none());
        assert_eq!(
            db2.get_cf(CF, b"cs/1").expect("cs/1").as_deref(),
            Some(b"c1".as_slice())
        );
        assert_eq!(
            db2.get_cf("default", b"def/1").expect("def/1").as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(db2.get_cf("default", b"def/2").expect("def/2"), None);
        assert_eq!(
            db2.get_cf("default", b"def/3").expect("def/3").as_deref(),
            Some(b"v3".as_slice())
        );
    }
}

#[test]
fn bug_n1_short_write_on_manifest_append_rolls_back_and_blocks_later_appends() {
    let blob1 = vec![0x51u8; 8192];
    let blob2 = vec![0x52u8; 8192];

    // Subtest A: short write during MANIFEST append; rollback SetLen succeeds.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");

        write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1"), (b"b1", blob1.as_slice())]);
        db.flush_cf(CF).expect("flush 1");

        let manifest_name = fs::read_to_string(dir.path().join("CURRENT"))
            .expect("CURRENT")
            .trim()
            .to_string();
        let manifest_path = dir.path().join(&manifest_name);
        let len_before = fs::metadata(&manifest_path).expect("stat").len();

        write_and_sync_wal(&mut db, cf, &[(b"k2", b"v2"), (b"b2", blob2.as_slice())]);

        let flush2_res = {
            let _guard = install_hook(|ev| {
                if ev.op == IoOp::Write && ev.target == IoTarget::Manifest {
                    return FaultAction::ShortWrite {
                        prefix_bytes: 11,
                        kind: ErrorKind::Other,
                    };
                }
                FaultAction::Continue
            });
            db.flush_cf(CF)
        };
        assert!(flush2_res.is_err(), "short MANIFEST write must return Err");
        assert_eq!(
            fs::metadata(&manifest_path)
                .expect("stat after rollback")
                .len(),
            len_before,
            "failed MANIFEST append must truncate torn bytes back to initial_len"
        );

        // Live handle must refuse subsequent writes/flushes until reopen.
        let mut b3 = WriteBatch::default();
        b3.put_cf(cf, b"k3", b"v3");
        assert!(
            db.write_batch(&b3, false).is_err(),
            "live handle must reject writes after failed MANIFEST append"
        );
        assert!(
            db.flush_cf(CF).is_err(),
            "live handle must reject flush_cf after failed MANIFEST append"
        );
        drop(db);

        // Reopen recovers both flush 1 (SST/blob) and batch 2 (from un-unlinked WAL).
        let mut reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen");
        assert_eq!(
            reopened.get_cf(CF, b"k1").expect("k1").as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(
            reopened.get_cf(CF, b"b1").expect("b1").as_deref(),
            Some(blob1.as_slice())
        );
        assert_eq!(
            reopened.get_cf(CF, b"k2").expect("k2").as_deref(),
            Some(b"v2".as_slice())
        );
        assert_eq!(
            reopened.get_cf(CF, b"b2").expect("b2").as_deref(),
            Some(blob2.as_slice())
        );

        // New flushes after reopen append cleanly and survive a second reopen.
        let cf = reopened.cf_id(CF).expect("cf");
        write_and_sync_wal(&mut reopened, cf, &[(b"k3", b"v3")]);
        reopened.flush_cf(CF).expect("flush 3");
        drop(reopened);

        let db3 = Db::open_rw(dir.path(), &[CF]).expect("reopen 2");
        assert_eq!(
            db3.get_cf(CF, b"k1").expect("k1").as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(
            db3.get_cf(CF, b"k2").expect("k2").as_deref(),
            Some(b"v2".as_slice())
        );
        assert_eq!(
            db3.get_cf(CF, b"k3").expect("k3").as_deref(),
            Some(b"v3".as_slice())
        );
    }

    // Subtest B: short write AND rollback SetLen ALSO fails -> torn tail stays at EOF only,
    // no later edit can be appended after it, and reopen cleanly truncates the EOF tail.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");

        write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1")]);
        db.flush_cf(CF).expect("flush 1");
        write_and_sync_wal(&mut db, cf, &[(b"k2", b"v2")]);

        let flush2_res = {
            let _guard = install_hook(|ev| {
                if ev.op == IoOp::Write && ev.target == IoTarget::Manifest {
                    return FaultAction::ShortWrite {
                        prefix_bytes: 11,
                        kind: ErrorKind::Other,
                    };
                }
                if ev.op == IoOp::SetLen && ev.target == IoTarget::Manifest {
                    return FaultAction::Fail(ErrorKind::Other);
                }
                FaultAction::Continue
            });
            db.flush_cf(CF)
        };
        assert!(flush2_res.is_err());

        // Attempting a later flush on the same handle must be rejected so no edit lands after
        // the torn tail.
        assert!(
            db.flush_cf(CF).is_err(),
            "must never append a MANIFEST edit after an unrolled-back torn record"
        );
        drop(db);

        let reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen after EOF tear");
        assert_eq!(
            reopened.get_cf(CF, b"k1").expect("k1").as_deref(),
            Some(b"v1".as_slice())
        );
        assert_eq!(
            reopened.get_cf(CF, b"k2").expect("k2").as_deref(),
            Some(b"v2".as_slice())
        );
    }
}

#[test]
fn power_loss_simulator_all_flush_and_compaction_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let blob1 = vec![0x61u8; 8192];
    let blob2 = vec![0x62u8; 8192];

    let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
    let cf = db.cf_id(CF).expect("cf_id");
    write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1"), (b"b1", blob1.as_slice())]);

    let model = Rc::new(RefCell::new(PowerLossModel::new(dir.path())));
    {
        let m = Rc::clone(&model);
        let _guard = install_hook(move |ev| {
            m.borrow_mut().on_event(ev);
            FaultAction::Continue
        });
        db.flush_cf(CF).expect("flush 1");
    }
    let flush1_snaps = std::mem::take(&mut model.borrow_mut().snapshots);
    assert!(
        !flush1_snaps.is_empty(),
        "expected at least one unlink snapshot during flush 1"
    );
    for (label, image) in &flush1_snaps {
        materialize_and_verify(image, label, &[(b"k1", b"v1"), (b"b1", blob1.as_slice())]);
    }

    // Second flush + full compaction with blob relocation.
    write_and_sync_wal(&mut db, cf, &[(b"k2", b"v2"), (b"b2", blob2.as_slice())]);
    model.borrow_mut().seed_existing_durable();
    {
        let m = Rc::clone(&model);
        let _guard = install_hook(move |ev| {
            m.borrow_mut().on_event(ev);
            FaultAction::Continue
        });
        db.flush_cf(CF).expect("flush 2");
        db.compact_cf(CF, true).expect("compact_cf");
    }
    let compact_snaps = std::mem::take(&mut model.borrow_mut().snapshots);
    assert!(
        !compact_snaps.is_empty(),
        "expected unlink snapshots during flush 2 / compaction"
    );
    for (label, image) in &compact_snaps {
        materialize_and_verify(
            image,
            label,
            &[
                (b"k1", b"v1"),
                (b"b1", blob1.as_slice()),
                (b"k2", b"v2"),
                (b"b2", blob2.as_slice()),
            ],
        );
    }
}

#[test]
fn round2_1_torn_wal_repaired_on_reopen_survives_second_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");
        write_and_sync_wal(&mut db, cf, &[(b"key/a", b"val-a")]);
    }

    // Append a physically short 4-byte torn header to the active WAL.
    let wals = list_ext(dir.path(), "log");
    let first_wal = dir.path().join(wals.last().expect("active wal"));
    fs::OpenOptions::new()
        .append(true)
        .open(&first_wal)
        .expect("open wal")
        .write_all(&[0x11, 0x22, 0x33, 0x44])
        .expect("append torn header");

    // First writable reopen recovers key/a, repairs the torn WAL tail, and opens a newer WAL.
    {
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("first reopen");
        assert!(
            db.wal_recovery_corruption().is_none(),
            "newest-WAL torn tail is a normal tear, not WAL corruption"
        );
        assert_eq!(
            db.get_cf(CF, b"key/a").expect("get a").as_deref(),
            Some(b"val-a".as_slice())
        );
        let cf = db.cf_id(CF).expect("cf_id");
        write_and_sync_wal(&mut db, cf, &[(b"key/b", b"val-b")]);
    }

    // Second reopen: the first WAL is now an older WAL; it must open cleanly with both A and B.
    let db = Db::open_rw(dir.path(), &[CF]).expect("second reopen must succeed");
    assert!(
        db.wal_recovery_corruption().is_none(),
        "repaired older WAL must not trigger point-in-time recovery or skip key/b"
    );
    assert_eq!(
        db.get_cf(CF, b"key/a").expect("get a").as_deref(),
        Some(b"val-a".as_slice())
    );
    assert_eq!(
        db.get_cf(CF, b"key/b").expect("get b").as_deref(),
        Some(b"val-b".as_slice())
    );
}

#[test]
fn round2_2_genuine_torn_tail_with_embedded_log_frame_reopens_cleanly() {
    use tinyrocks::log::{LogWriter, read_records_with_valid_len};

    // Build a valid CRC-checked RocksDB log frame to embed as arbitrary user payload bytes.
    let mut embedded_frame = Vec::new();
    {
        let mut inner = LogWriter::new(&mut embedded_frame, 0);
        inner.add_record(b"embedded-log-payload").expect("inner");
        inner.flush().expect("flush");
    }

    // Write record 1 + record 2 whose payload starts with `embedded_frame` plus trailing bytes,
    // then physically cut record 2 off right at the end of `embedded_frame`.
    let mut full_log = Vec::new();
    let rec1_end;
    {
        let mut lw = LogWriter::new(&mut full_log, 0);
        lw.add_record(b"first-valid-record").expect("rec1");
        lw.flush().expect("flush rec1");
        rec1_end = lw.into_inner().len();
    }
    let mut payload2 = embedded_frame.clone();
    payload2.extend_from_slice(b"trailing-bytes-cut-off-by-crash");
    {
        let mut lw = LogWriter::new(&mut full_log, rec1_end);
        lw.add_record(&payload2).expect("rec2");
        lw.flush().expect("flush rec2");
    }
    // Truncate inside record 2 immediately after the embedded valid frame.
    let cut_len = rec1_end + HEADER_SIZE + embedded_frame.len();
    full_log.truncate(cut_len);

    let (records, valid_len) =
        read_records_with_valid_len(&full_log, true).expect("genuine torn tail must succeed");
    assert_eq!(records, vec![b"first-valid-record".to_vec()]);
    assert_eq!(valid_len, rec1_end);

    // Also verify end-to-end through a real DB WAL containing an embedded log frame in a torn value.
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");
        write_and_sync_wal(&mut db, cf, &[(b"committed", b"ok")]);
    }
    let wals = list_ext(dir.path(), "log");
    let wal_path = dir.path().join(wals.last().expect("wal"));
    let orig_len = fs::metadata(&wal_path).expect("stat").len() as usize;
    let mut torn_rec = Vec::new();
    {
        let mut lw = LogWriter::new(&mut torn_rec, orig_len);
        lw.add_record(&payload2).expect("rec");
        lw.flush().expect("flush");
    }
    torn_rec.truncate(HEADER_SIZE + embedded_frame.len());
    fs::OpenOptions::new()
        .append(true)
        .open(&wal_path)
        .expect("open wal")
        .write_all(&torn_rec)
        .expect("append torn wal");

    let reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen with embedded-frame torn WAL");
    assert_eq!(
        reopened.get_cf(CF, b"committed").expect("get").as_deref(),
        Some(b"ok".as_slice())
    );
}

#[test]
fn round2_3_writable_reopen_syncs_manifest_before_unlinking_old_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
    let cf = db.cf_id(CF).expect("cf_id");
    write_and_sync_wal(&mut db, cf, &[(b"k1", b"v1")]);
    let old_wals = list_ext(dir.path(), "log");
    assert!(!old_wals.is_empty());

    // Flush writes SST + dir sync + complete MANIFEST edit, then fails MANIFEST SyncData AND
    // rollback SetLen, leaving the complete edit in the OS page cache without a durable sync.
    let flush_res = {
        let _guard = install_hook(|ev| {
            if ev.target == IoTarget::Manifest && matches!(ev.op, IoOp::SyncData | IoOp::SetLen) {
                return FaultAction::Fail(ErrorKind::Other);
            }
            FaultAction::Continue
        });
        db.flush_cf(CF)
    };
    assert!(
        flush_res.is_err(),
        "flush_cf must fail when MANIFEST sync fails"
    );
    drop(db);

    // Reopen writable while MANIFEST SyncData fails: open_rw MUST fail before unlinking the old WAL.
    let unlinked_wal = Rc::new(RefCell::new(false));
    let reopen_res = {
        let unlinked = Rc::clone(&unlinked_wal);
        let _guard = install_hook(move |ev| {
            if ev.op == IoOp::RemoveFile && ev.target == IoTarget::Wal {
                *unlinked.borrow_mut() = true;
            }
            if ev.op == IoOp::SyncData && ev.target == IoTarget::Manifest {
                return FaultAction::Fail(ErrorKind::Other);
            }
            FaultAction::Continue
        });
        Db::open_rw(dir.path(), &[CF])
    };
    assert!(
        reopen_res.is_err(),
        "writable reopen must sync the selected MANIFEST before retiring old files"
    );
    assert!(
        !*unlinked_wal.borrow(),
        "writable reopen must NOT unlink old WAL when MANIFEST sync fails"
    );
    for wal in &old_wals {
        assert!(
            dir.path().join(wal).exists(),
            "old WAL {wal} must still exist after failed MANIFEST sync on reopen"
        );
    }

    // With MANIFEST sync restored, reopen succeeds and preserves k1.
    let recovered = Db::open_rw(dir.path(), &[CF]).expect("clean reopen");
    assert_eq!(
        recovered.get_cf(CF, b"k1").expect("k1").as_deref(),
        Some(b"v1".as_slice())
    );
}

#[test]
fn round2_4_failed_first_manifest_write_does_not_poison_next_open() {
    let dir = tempfile::tempdir().expect("tempdir");

    // First open fails with a short MANIFEST write and failed rollback SetLen, leaving a torn
    // unpublished MANIFEST-000001 and no CURRENT file.
    let first_open = {
        let _guard = install_hook(|ev| {
            if ev.op == IoOp::Write && ev.target == IoTarget::Manifest {
                return FaultAction::ShortWrite {
                    prefix_bytes: 11,
                    kind: ErrorKind::Other,
                };
            }
            if ev.op == IoOp::SetLen && ev.target == IoTarget::Manifest {
                return FaultAction::Fail(ErrorKind::Other);
            }
            FaultAction::Continue
        });
        Db::open_rw(dir.path(), &[CF])
    };
    assert!(
        first_open.is_err(),
        "first open must fail on short manifest write"
    );
    assert!(
        !dir.path().join("CURRENT").exists(),
        "CURRENT must not exist after failed first manifest write"
    );

    // Next open must recover cleanly instead of appending after the unpublished torn bytes.
    let mut db = Db::open_rw(dir.path(), &[CF])
        .expect("reopen after failed first manifest write must succeed");
    let cf = db.cf_id(CF).expect("cf_id");
    write_and_sync_wal(&mut db, cf, &[(b"init/1", b"ok")]);
    db.flush_cf(CF).expect("flush");
    drop(db);

    let reopened = Db::open_rw(dir.path(), &[CF]).expect("second reopen");
    assert_eq!(
        reopened.get_cf(CF, b"init/1").expect("get").as_deref(),
        Some(b"ok".as_slice())
    );
}

#[test]
fn round2_6_incremental_l0_to_l1_compaction_syncs_before_manifest_and_unlinks_after() {
    // Part A: verify exact sync ordering when the 8th L0 flush triggers `compact_l0_to_l1`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");

        for i in 0u8..7 {
            let k = format!("inc/{i:02}");
            let v = format!("val-{i:02}");
            write_and_sync_wal(&mut db, cf, &[(k.as_bytes(), v.as_bytes())]);
            db.flush_cf(CF).expect("flush 0..7");
        }
        assert_eq!(db.l0_file_count(CF).expect("l0 count"), 7);

        write_and_sync_wal(&mut db, cf, &[(b"inc/07", b"val-07")]);

        let events: Rc<RefCell<Vec<IoEvent>>> = Rc::new(RefCell::new(Vec::new()));
        {
            let evs = Rc::clone(&events);
            let _guard = install_hook(move |ev| {
                evs.borrow_mut().push(ev.clone());
                FaultAction::Continue
            });
            db.flush_cf(CF)
                .expect("8th flush triggers L0->L1 compaction");
        }
        assert_eq!(db.l0_file_count(CF).expect("l0 cleared"), 0);
        assert!(db.l1_file_count(CF).expect("l1 created") >= 1);

        // Slice events after the flush's WAL unlink to inspect `compact_l0_to_l1` alone.
        let evs = events.borrow();
        let wal_unlink = evs
            .iter()
            .position(|e| e.op == IoOp::RemoveFile && e.target == IoTarget::Wal)
            .expect("8th flush must unlink obsolete WAL");
        let comp = &evs[wal_unlink + 1..];

        let idx_sst_sync = comp
            .iter()
            .position(|e| e.op == IoOp::SyncData && e.target == IoTarget::Sst)
            .expect("compact_l0_to_l1 must sync_data new L1 SST");
        let idx_manifest_write = comp
            .iter()
            .position(|e| e.op == IoOp::Write && e.target == IoTarget::Manifest)
            .expect("compact_l0_to_l1 must write MANIFEST");
        let idx_pre_dir_sync = comp
            .iter()
            .enumerate()
            .find(|(i, e)| *i > idx_sst_sync && *i < idx_manifest_write && e.op == IoOp::SyncDir)
            .map(|(i, _)| i)
            .expect(
                "compact_l0_to_l1 must sync_dir after L1 SST creation and BEFORE MANIFEST write",
            );
        let idx_manifest_sync = comp
            .iter()
            .enumerate()
            .find(|(i, e)| {
                *i > idx_manifest_write && e.op == IoOp::SyncData && e.target == IoTarget::Manifest
            })
            .map(|(i, _)| i)
            .expect("compact_l0_to_l1 must sync_data MANIFEST");
        let idx_post_dir_sync = comp
            .iter()
            .enumerate()
            .find(|(i, e)| *i > idx_manifest_sync && e.op == IoOp::SyncDir)
            .map(|(i, _)| i)
            .expect("compact_l0_to_l1 must sync_dir after MANIFEST sync");
        let idx_first_sst_unlink = comp
            .iter()
            .position(|e| e.op == IoOp::RemoveFile && e.target == IoTarget::Sst)
            .expect("compact_l0_to_l1 must unlink L0 SSTs after MANIFEST sync");

        assert!(idx_sst_sync < idx_pre_dir_sync);
        assert!(idx_pre_dir_sync < idx_manifest_write);
        assert!(idx_manifest_write < idx_manifest_sync);
        assert!(idx_manifest_sync < idx_post_dir_sync);
        assert!(idx_post_dir_sync < idx_first_sst_unlink);
    }

    // Part B: fail `compact_l0_to_l1`'s pre-MANIFEST SyncDir (3rd SyncDir during the 8th flush)
    // and verify zero L0 SSTs are unlinked and all 8 flushed batches survive reopen.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let cf = db.cf_id(CF).expect("cf_id");
        for i in 0u8..7 {
            let k = format!("inc/{i:02}");
            let v = format!("val-{i:02}");
            write_and_sync_wal(&mut db, cf, &[(k.as_bytes(), v.as_bytes())]);
            db.flush_cf(CF).expect("flush 0..7");
        }
        write_and_sync_wal(&mut db, cf, &[(b"inc/07", b"val-07")]);

        let unlinked_sst = Rc::new(RefCell::new(false));
        let dir_syncs = Rc::new(RefCell::new(0usize));
        let res = {
            let unlinked = Rc::clone(&unlinked_sst);
            let syncs = Rc::clone(&dir_syncs);
            let _guard = install_hook(move |ev| {
                if ev.op == IoOp::RemoveFile && ev.target == IoTarget::Sst {
                    *unlinked.borrow_mut() = true;
                }
                if ev.op == IoOp::SyncDir {
                    let mut n = syncs.borrow_mut();
                    *n += 1;
                    // 1 = flush pre-manifest SyncDir, 2 = flush post-manifest SyncDir,
                    // 3 = compact_l0_to_l1 pre-manifest SyncDir.
                    if *n == 3 {
                        return FaultAction::Fail(ErrorKind::Other);
                    }
                }
                FaultAction::Continue
            });
            db.flush_cf(CF)
        };
        assert!(
            res.is_err(),
            "compact_l0_to_l1 must fail when its pre-MANIFEST SyncDir fails"
        );
        assert!(
            !*unlinked_sst.borrow(),
            "compact_l0_to_l1 must NOT unlink input SSTs when pre-MANIFEST SyncDir fails"
        );
        drop(db);

        let reopened = Db::open_rw(dir.path(), &[CF]).expect("reopen after failed L0->L1");
        for i in 0u8..8 {
            let k = format!("inc/{i:02}");
            let v = format!("val-{i:02}");
            assert_eq!(
                reopened.get_cf(CF, k.as_bytes()).expect("get").as_deref(),
                Some(v.as_bytes()),
                "lost key {k} after failed L0->L1 compaction"
            );
        }
    }
}

#[test]
fn round2_7_wal_rotation_syncs_old_wal_and_explicit_wal_sync_covers_prior_live_wals() {
    // Part A: At WAL rotation with sync_on_flush=true, flush_cf must sync the old WAL BEFORE
    // creating the new WAL file (not merely before dropping the old writer or syncing MANIFEST).
    // Fail-before check: write records after the last sync, assert unsynced bytes exist in the
    // old WAL, and at the very first I/O hook where the new WAL file exists on disk, keep the
    // new WAL file and cut the old WAL mid-record inside whatever unsynced range remains.
    // Wrong order (new WAL created before old WAL is synced): unsynced range still exists, old
    // WAL is torn mid-record, and reopen fails/reports corruption. Right order: unsynced range
    // is empty, nothing is cut, and reopen succeeds cleanly with all writes intact.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        let default_cf = db.cf_id("default").expect("default cf");
        let corestore_cf = db.cf_id(CF).expect("corestore cf");

        // Synced prefix in WAL #1.
        write_and_sync_wal(&mut db, default_cf, &[(b"fam_a/base", b"base-a")]);
        let wals_before = list_ext(dir.path(), "log");
        assert_eq!(wals_before.len(), 1);
        let old_wal_name = wals_before[0].clone();
        let old_wal_path = dir.path().join(&old_wal_name);
        let synced_prefix_len = fs::metadata(&old_wal_path).expect("stat base").len() as usize;

        // Unsynced writes appended to WAL #1 for both CFs before rotating via flush_cf(CF).
        let mut batch = WriteBatch::default();
        batch.put_cf(default_cf, b"fam_a/key", b"val-a-unsynced-before-rotate");
        batch.put_cf(corestore_cf, b"fam_b/key", b"val-b-unsynced-before-rotate");
        db.write_batch(&batch, false).expect("write both CFs");
        let full_wal_len = fs::metadata(&old_wal_path).expect("stat full").len() as usize;
        assert!(
            full_wal_len > synced_prefix_len + 16,
            "old WAL must have unsynced bytes before rotation"
        );

        // Track durable synced length of `old_wal_name` and capture a power-cut crash image at
        // the very first I/O hook where the new WAL file exists on disk (BEFORE updating
        // durable_len for the current event, since hooks fire before the syscall executes).
        type CrashImage = BTreeMap<String, Vec<u8>>;
        let durable_old_wal_len = Rc::new(RefCell::new(synced_prefix_len));
        let crash_image: Rc<RefCell<Option<CrashImage>>> = Rc::new(RefCell::new(None));
        {
            let durable_len = Rc::clone(&durable_old_wal_len);
            let snap = Rc::clone(&crash_image);
            let db_dir = dir.path().to_path_buf();
            let target_wal = old_wal_name.clone();
            let _guard = install_hook(move |ev| {
                let current_wals = list_ext(&db_dir, "log");
                if snap.borrow().is_none() && current_wals.len() >= 2 {
                    let synced = *durable_len.borrow();
                    let mut mid_cut_img = BTreeMap::new();
                    for entry in fs::read_dir(&db_dir).expect("read_dir").flatten() {
                        let p = entry.path();
                        if p.is_file()
                            && let Some(name) = p.file_name().and_then(|n| n.to_str())
                            && name != "LOCK"
                        {
                            let mut bytes = fs::read(&p).expect("read file");
                            if name == target_wal && bytes.len() > synced {
                                // Cut mid-record inside whatever unsynced range remains.
                                let cut = (synced + 5).min(bytes.len() - 1);
                                bytes.truncate(cut);
                            }
                            mid_cut_img.insert(name.to_string(), bytes);
                        }
                    }
                    *snap.borrow_mut() = Some(mid_cut_img);
                }
                if ev.op == IoOp::SyncData
                    && ev.target == IoTarget::Wal
                    && ev.path.file_name().and_then(|n| n.to_str()) == Some(target_wal.as_str())
                    && let Ok(meta) = fs::metadata(&ev.path)
                {
                    *durable_len.borrow_mut() = meta.len() as usize;
                }
                FaultAction::Continue
            });
            db.flush_cf(CF).expect("flush corestore");
        }

        let img = crash_image
            .borrow_mut()
            .take()
            .expect("must have captured crash image right after new WAL creation");
        let crash_wals: Vec<&String> = img.keys().filter(|k| k.ends_with(".log")).collect();
        assert!(
            crash_wals.len() >= 2,
            "crash image must contain both old WAL and new WAL: {crash_wals:?}"
        );
        let crash_dir = tempfile::tempdir().expect("crash tempdir");
        for (fname, bytes) in &img {
            fs::write(crash_dir.path().join(fname), bytes).expect("write crash file");
        }
        let reopened = Db::open_rw(crash_dir.path(), &[CF])
            .expect("reopen after new WAL creation must succeed");
        assert!(
            reopened.wal_recovery_corruption().is_none(),
            "old WAL must be whole on disk before new WAL exists, got corruption: {:?}",
            reopened.wal_recovery_corruption()
        );
        assert_eq!(
            reopened
                .get_cf("default", b"fam_a/base")
                .expect("base")
                .as_deref(),
            Some(b"base-a".as_slice())
        );
        assert_eq!(
            reopened
                .get_cf("default", b"fam_a/key")
                .expect("fam_a")
                .as_deref(),
            Some(b"val-a-unsynced-before-rotate".as_slice())
        );
        assert_eq!(
            reopened.get_cf(CF, b"fam_b/key").expect("fam_b").as_deref(),
            Some(b"val-b-unsynced-before-rotate".as_slice())
        );
    }

    // Part B: Explicit flush_wal(true) must also sync any prior still-live unsynced WAL
    // (e.g. rotated while sync_on_flush=false or retained across reopen), and a sync error
    // on that prior WAL must fail flush_wal(true) and poison writes until reopen.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut db = Db::open_rw(dir.path(), &[CF]).expect("open");
        db.set_sync_on_flush(false);
        let default_cf = db.cf_id("default").expect("default cf");
        let corestore_cf = db.cf_id(CF).expect("corestore cf");

        let mut batch = WriteBatch::default();
        batch.put_cf(default_cf, b"fam_a/key", b"val-a");
        batch.put_cf(corestore_cf, b"fam_b/key", b"val-b");
        db.write_batch(&batch, false).expect("write both CFs");

        let wals_before_flush = list_ext(dir.path(), "log");
        assert_eq!(wals_before_flush.len(), 1);
        let prior_wal_name = wals_before_flush[0].clone();

        db.flush_cf(CF).expect("flush corestore (relaxed)");
        let wals_after_flush = list_ext(dir.path(), "log");
        assert!(
            wals_after_flush.contains(&prior_wal_name),
            "prior WAL must stay live for unflushed default CF"
        );
        assert!(wals_after_flush.len() >= 2);

        let synced_wals: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
        {
            let synced = Rc::clone(&synced_wals);
            let _guard = install_hook(move |ev| {
                if ev.op == IoOp::SyncData
                    && ev.target == IoTarget::Wal
                    && let Some(name) = ev.path.file_name().and_then(|n| n.to_str())
                {
                    synced.borrow_mut().push(name.to_string());
                }
                FaultAction::Continue
            });
            db.flush_wal(true).expect("flush_wal(true)");
        }
        assert!(
            synced_wals.borrow().contains(&prior_wal_name),
            "flush_wal(true) must sync prior live WAL {prior_wal_name}; synced: {:?}",
            synced_wals.borrow()
        );

        let mut b2 = WriteBatch::default();
        b2.put_cf(default_cf, b"fam_a/key2", b"val-a2");
        b2.put_cf(corestore_cf, b"fam_b/key2", b"val-b2");
        db.write_batch(&b2, false).expect("write second batch");
        let prior_wal2 = list_ext(dir.path(), "log").last().expect("wal2").clone();
        db.flush_cf(CF).expect("flush corestore 2 (relaxed)");

        let fail_res = {
            let target_name = prior_wal2.clone();
            let _guard = install_hook(move |ev| {
                if ev.op == IoOp::SyncData
                    && ev.target == IoTarget::Wal
                    && ev.path.file_name().and_then(|n| n.to_str()) == Some(target_name.as_str())
                {
                    return FaultAction::Fail(ErrorKind::Other);
                }
                FaultAction::Continue
            });
            db.flush_wal(true)
        };
        assert!(
            fail_res.is_err(),
            "flush_wal(true) must fail when syncing a prior still-live WAL fails"
        );
        let mut b3 = WriteBatch::default();
        b3.put_cf(default_cf, b"fam_a/poisoned", b"nope");
        assert!(
            db.write_batch(&b3, false).is_err(),
            "failed prior-WAL sync must poison subsequent writes until reopen"
        );
    }
}
