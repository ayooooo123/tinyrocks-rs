# tinyrocks

`tinyrocks` is a minimal, pure-Rust LSM storage engine compatible with RocksDB 10.x's on-disk format. It is built for Rust applications—such as `hypercore-storage-rs`—that need to read and write RocksDB-compatible databases without linking C++ RocksDB in production.

## Format Compatibility

`tinyrocks` implements the RocksDB 10.x on-disk subset verified against upstream C++ RocksDB in `tests/rocksdb_interop.rs`:

- **SSTables:** `BlockBasedTable` format versions `v0` through `v6` (`src/sst.rs`, `src/sst_writer.rs`).
- **Checksums:** `CRC32C` and `XXH3` / `XXH32` / `XXH64` (`crc32c`, `xxhash-rust`).
- **Compression:** Snappy read fallback (`src/snappy.rs`).
- **Integrated BlobDB:** `.blob` file reading, writing, garbage tracking, and compaction relocation (`src/blob.rs`).
- **Range tombstones:** Range deletions across memtables and SSTables (`src/range_del.rs`).
- **WAL & MANIFEST:** Write-ahead log recovery, `MANIFEST` / `CURRENT` version edits, and L0/L1 compaction (`src/wal.rs`, `src/manifest.rs`, `src/manifest_writer.rs`).
- **Column families:** Multi-column-family reads, writes, scans, flushes, and compactions.

## Usage

Add `tinyrocks` to your `Cargo.toml` (requires Rust 1.90+, edition 2024):

```rust
use std::path::Path;
use tinyrocks::{Db, ScanDirection, WriteBatch};

fn main() -> tinyrocks::Result<()> {
    let db = Db::open_rw(Path::new("/tmp/my-tinyrocks-db"), &["default", "corestore"])?;
    let cf_id = db.cf_id("corestore")?;

    let mut batch = WriteBatch::default();
    batch.put_cf(cf_id, b"k1", b"v1");
    batch.put_cf(cf_id, b"k2", b"v2");
    batch.delete_range_cf(cf_id, b"a", b"b");
    db.write_batch(&batch, false)?;

    assert_eq!(db.get_cf("corestore", b"k1")?, Some(b"v1".to_vec()));

    let rows = db.scan_cf("corestore", Some(b"k1"), None, ScanDirection::Forward)?;
    assert_eq!(rows.len(), 2);

    db.flush_cf("corestore")?;
    db.compact_cf("corestore", false)?;
    Ok(())
}
```

For read-only access or in-memory testing, use `Db::open_read_only(dir)` or `Db::open_memory(&["default"])`.

## Development and Testing

Run formatting, lints, and unit tests:

```bash
cargo fmt --check
cargo clippy --lib -- -D warnings
cargo test --lib
```

Run crash/durability boundary tests (requires the `fault-injection` feature, which must never be enabled in normal or build dependencies):

```bash
cargo test --features fault-injection --test durability_boundaries
```

Run RocksDB C++ interoperability and L1 splitting oracle tests (uses the `rocksdb` dev-dependency; run in release mode single-threaded):

```bash
cargo test --release --test l1_splitting -- --test-threads=1
cargo test --release --test rocksdb_interop -- --test-threads=1
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
