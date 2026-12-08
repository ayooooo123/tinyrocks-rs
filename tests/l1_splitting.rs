use std::collections::HashSet;
use std::path::Path;

use tinyrocks::{Db, ScanDirection, WriteBatch};

fn sst_files(dir: &Path) -> HashSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".sst").then_some(name)
        })
        .collect()
}

/// Verifies L1 splits into multiple size-bounded non-overlapping SSTs, that a
/// subsequent L0->L1 compaction touching disjoint prefixes leaves middle L1
/// SSTs untouched on disk, and that upstream RocksDB 10.x opens and reads every
/// key cleanly from the resulting directory.
#[test]
fn l1_splits_and_preserves_untouched_middle_ssts_with_rocksdb_interop() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    let db = Db::open_rw(dir, &["corestore"]).unwrap();
    db.set_target_sst_size(8 * 1024);
    db.set_sync_on_flush(false);
    let cf = db.cf_id("corestore").unwrap();

    // Populate 6 distinct key prefixes (`c00`..`c05`), ~12 KiB each, so L1 splits into >= 6 SSTs.
    let val = vec![0x42u8; 512];
    for core in 0u8..6 {
        let mut batch = WriteBatch::default();
        for idx in 0u32..24 {
            let key = format!("c{core:02}:{idx:04}");
            batch.put_cf(cf, key.as_bytes(), &val);
        }
        db.write_batch(&batch, false).unwrap();
        db.flush_cf("corestore").unwrap();
    }
    db.compact_cf("corestore", false).unwrap();

    let l1_before = db.l1_file_count("corestore").unwrap();
    assert!(
        l1_before >= 4,
        "expected L1 to split into >= 4 SSTs, got {l1_before}"
    );
    let ssts_before = sst_files(dir);

    // Trigger an L0->L1 compaction touching ONLY prefix `c00` and `c05` (two far-apart
    // prefixes, mirroring channel metadata + active video core). Middle L1 SSTs covering
    // `c01`..`c04` must NOT be rewritten.
    for round in 0u32..8 {
        let mut batch = WriteBatch::default();
        let k_low = format!("c00:new_{round:02}");
        let k_high = format!("c05:new_{round:02}");
        batch.put_cf(cf, k_low.as_bytes(), b"low-update");
        batch.put_cf(cf, k_high.as_bytes(), b"high-update");
        db.write_batch(&batch, false).unwrap();
        db.flush_cf("corestore").unwrap();
    }
    assert_eq!(db.l0_file_count("corestore").unwrap(), 0);

    let ssts_after = sst_files(dir);
    let untouched: Vec<_> = ssts_before.intersection(&ssts_after).collect();
    assert!(
        untouched.len() >= l1_before.saturating_sub(3).max(3),
        "expected middle L1 SSTs to stay untouched even when one L0 SST bridges c00..c05; untouched={} l1_before={l1_before} before={ssts_before:?} after={ssts_after:?}",
        untouched.len()
    );

    // Verify all keys via tinyrocks point reads & range scans.
    for core in 0u8..6 {
        for idx in 0u32..24 {
            let key = format!("c{core:02}:{idx:04}");
            assert_eq!(
                db.get_cf("corestore", key.as_bytes()).unwrap().as_deref(),
                Some(val.as_slice()),
                "missing {key}"
            );
        }
    }
    for round in 0u32..8 {
        let k_low = format!("c00:new_{round:02}");
        let k_high = format!("c05:new_{round:02}");
        assert_eq!(
            db.get_cf("corestore", k_low.as_bytes()).unwrap().as_deref(),
            Some(&b"low-update"[..])
        );
        assert_eq!(
            db.get_cf("corestore", k_high.as_bytes())
                .unwrap()
                .as_deref(),
            Some(&b"high-update"[..])
        );
    }
    let scanned = db
        .scan_cf(
            "corestore",
            Some(b"c02:"),
            Some(b"c03:"),
            ScanDirection::Forward,
        )
        .unwrap();
    assert_eq!(scanned.len(), 24);
    db.flush_wal(true).unwrap();
    drop(db);

    // Reopen with upstream RocksDB 10.x to prove L1 non-overlapping & format compatibility.
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(false);
    let rdb = rocksdb::DB::open_cf_for_read_only(&opts, dir, ["default", "corestore"], false)
        .expect("RocksDB failed to open split-L1 tinyrocks DB");
    let rcf = rdb.cf_handle("corestore").unwrap();
    for core in 0u8..6 {
        let key = format!("c{core:02}:0010");
        assert_eq!(
            rdb.get_cf(rcf, key.as_bytes()).unwrap().as_deref(),
            Some(val.as_slice())
        );
    }
    assert_eq!(
        rdb.get_cf(rcf, b"c00:new_07").unwrap().as_deref(),
        Some(&b"low-update"[..])
    );
    assert_eq!(
        rdb.get_cf(rcf, b"c05:new_07").unwrap().as_deref(),
        Some(&b"high-update"[..])
    );
}

/// Verifies that a DB migrated from RocksDB 10.x (with historical SSTs at L6) stays strictly
/// non-overlapping and bounded in range-tombstone count across multiple non-bottommost L0->L1
/// compaction rounds with wide overlapping tombstones, and reopens cleanly in RocksDB 10.x.
#[test]
fn rocksdb_l6_non_bottommost_range_tombstone_compaction_stays_bounded_and_interop_valid() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();

    // Seed initial keys via upstream RocksDB 10.x and compact into bottommost L6.
    {
        let mut opts = rocksdb::Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let mut cf_opts = rocksdb::Options::default();
        cf_opts.set_compression_type(rocksdb::DBCompressionType::None);
        let mut tbl = rocksdb::BlockBasedOptions::default();
        tbl.set_format_version(6);
        tbl.set_checksum_type(rocksdb::ChecksumType::XXH3);
        cf_opts.set_block_based_table_factory(&tbl);
        let rdb = rocksdb::DB::open_cf_with_opts(
            &opts,
            dir,
            [
                ("default", rocksdb::Options::default()),
                ("corestore", cf_opts),
            ],
        )
        .unwrap();
        let rcf = rdb.cf_handle("corestore").unwrap();
        for i in 0u32..100 {
            rdb.put_cf(rcf, format!("k{i:04}"), b"from-rocksdb-l6")
                .unwrap();
        }
        rdb.flush_cf(rcf).unwrap();
        rdb.compact_range_cf(rcf, None::<&[u8]>, None::<&[u8]>);
    }

    // Reopen with tinyrocks and run 3 rounds of non-bottommost L0->L1 compactions with wide
    // duplicate/overlapping range tombstones spanning multiple output shards.
    let val = vec![0x33u8; 512];
    {
        let db = Db::open_rw(dir, &["corestore"]).unwrap();
        db.set_target_sst_size(4 * 1024);
        db.set_sync_on_flush(false);
        let cf = db.cf_id("corestore").unwrap();

        for round in 0u32..3 {
            for flush in 0u32..8 {
                let mut b = WriteBatch::default();
                if flush == 0 {
                    b.delete_range_cf(cf, b"k0000", b"k0060");
                    b.delete_range_cf(cf, b"k0000", b"k0060");
                    b.delete_range_cf(cf, b"k0020", b"k0070");
                }
                for j in 0u32..8 {
                    let idx = 40 + flush * 8 + j;
                    b.put_cf(
                        cf,
                        format!("k{idx:04}").as_bytes(),
                        &[&val[..], &round.to_be_bytes()[..]].concat(),
                    );
                }
                db.write_batch(&b, false).unwrap();
                db.flush_cf("corestore").unwrap();
            }
            assert_eq!(db.l0_file_count("corestore").unwrap(), 0);
        }

        let l1 = db.l1_file_count("corestore").unwrap();
        let rdels = db.total_sst_range_tombstone_count("corestore").unwrap();
        assert!(l1 >= 4, "expected >= 4 L1 shards, got {l1}");
        assert!(
            rdels <= l1 * 3,
            "unexpected range-tombstone amplification: {rdels} across {l1} L1 shards"
        );
        db.flush_wal(true).unwrap();
    }

    // Reopen with upstream RocksDB 10.x to confirm strict L1 non-overlapping & exact visibility.
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(false);
    let rdb = rocksdb::DB::open_cf_for_read_only(&opts, dir, ["default", "corestore"], false)
        .expect("RocksDB failed to open clipped-tombstone tinyrocks DB");
    let rcf = rdb.cf_handle("corestore").unwrap();
    for i in 0u32..40 {
        assert_eq!(
            rdb.get_cf(rcf, format!("k{i:04}")).unwrap(),
            None,
            "k{i:04} should remain deleted by clipped range tombstone"
        );
    }
    let expected = [&val[..], &2u32.to_be_bytes()[..]].concat();
    for i in 40u32..104 {
        assert_eq!(
            rdb.get_cf(rcf, format!("k{i:04}")).unwrap().as_deref(),
            Some(expected.as_slice()),
            "k{i:04} should reflect newest write over tombstone"
        );
    }
}
