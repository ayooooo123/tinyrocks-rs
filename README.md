# tinyrocks

`tinyrocks` is a minimal, pure-Rust LSM storage engine compatible with RocksDB 10.x's on-disk format. It is built for Rust applications—such as `hypercore-storage-rs`—that need to read and write RocksDB-compatible databases without linking C++ RocksDB in production.

## Format Compatibility

`tinyrocks` implements the RocksDB 10.x on-disk subset targeted by `hypercore-storage-rs` (with C++ RocksDB 10.4.2 `format_version(6)` + `XXH3` interoperability verified in `tests/rocksdb_interop.rs`):

- **SSTable reads (`src/sst.rs`):** `BlockBasedTable` format versions `v0` through `v6`, `CRC32C` / `XXH3` / `XXH32` / `XXH64` checksums, and Snappy decompression fallback (`src/snappy.rs`).
- **SSTable writes (`src/sst_writer.rs`):** `BlockBasedTable` format version `6` (uncompressed, `XXH3` + context checksum).
- **Integrated BlobDB:** `.blob` file reading, writing, garbage tracking, and compaction relocation (`src/blob.rs`).
- **Range tombstones:** Range deletions across memtables and SSTables (`src/range_del.rs`).
- **WAL & MANIFEST:** Write-ahead log recovery, `MANIFEST` / `CURRENT` version edits, and L0/L1 compaction (`src/wal.rs`, `src/manifest.rs`, `src/manifest_writer.rs`).
- **Column families:** Multi-column-family reads, writes, scans, flushes, and compactions.

## Usage

`tinyrocks` is not published to crates.io (`publish = false`). Add it as a git or path dependency (requires Rust 1.90+, edition 2024):

```toml
[dependencies]
tinyrocks = { git = "https://github.com/ayooooo123/tinyrocks-rs" }
```

`Db::open_rw` and `Db::open_memory` create the `"default"` column family automatically and accept any additional non-default column families:

```rust
use std::path::Path;
use tinyrocks::{Db, ScanDirection, WriteBatch};

fn main() -> tinyrocks::Result<()> {
    let db = Db::open_rw(Path::new("/tmp/my-tinyrocks-db"), &["corestore"])?;
    let cf_id = db.cf_id("corestore")?;

    let mut batch = WriteBatch::default();
    batch.put_cf(cf_id, b"k1", b"v1");
    batch.put_cf(cf_id, b"k2", b"v2");
    batch.delete_range_cf(cf_id, b"k2", b"k3");
    db.write_batch(&batch, false)?;

    assert_eq!(db.get_cf("corestore", b"k1")?, Some(b"v1".to_vec()));
    assert_eq!(db.get_cf("corestore", b"k2")?, None);

    let rows = db.scan_cf("corestore", Some(b"k1"), None, ScanDirection::Forward)?;
    assert_eq!(rows.len(), 1);

    db.flush_cf("corestore")?;
    db.compact_cf("corestore", false)?;
    Ok(())
}
```

### Opening Modes and Error Handling

- `Db::open_rw(dir, cf_names)` — opens or creates a read/write database directory.
- `Db::open_read_only(dir)` — opens an existing database read-only and replays live WAL files.
- `Db::open_memory(cf_names)` — creates a process-local in-memory database without touching disk.
- `tinyrocks::Error` variants: `Io(std::io::Error)`, `Corruption(String)`, `Unsupported(String)`, and `NotFound(String)`.

Tuning setters on `Db` include `set_write_buffer_size`, `set_target_sst_size`, `set_blob_file_size`, and `set_sync_on_flush`.

## Development and Testing

Run formatting, lints, and unit tests:

```bash
cargo fmt --check
cargo clippy --lib -- -D warnings
cargo test --lib
```

Run crash/durability boundary tests (requires the `fault-injection` feature, which CI enforces must never be enabled in default, normal, or build dependencies):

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
