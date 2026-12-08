//! RocksDB WAL (`WriteBatch`) decoder for replaying unflushed writes on open.

use std::collections::BTreeMap;

use crate::coding::{
    get_length_prefixed_slice, get_varint32, put_length_prefixed_slice, put_varint32,
};
use crate::keys::{InternalKey, ValueType};
use crate::log;
use crate::range_del::RangeTombstone;
use crate::{Error, Result};

const WRITE_BATCH_HEADER_SIZE: usize = 12;

#[derive(Debug, Clone)]
pub enum BatchOp {
    Put {
        cf_id: u32,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        cf_id: u32,
        key: Vec<u8>,
    },
    DeleteRange {
        cf_id: u32,
        start: Vec<u8>,
        end: Vec<u8>,
    },
}

/// Encodes a RocksDB `WriteBatch` payload starting at `first_seqno`.
pub fn encode_write_batch(first_seqno: u64, ops: &[BatchOp]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WRITE_BATCH_HEADER_SIZE + ops.len() * 32);
    out.extend_from_slice(&first_seqno.to_le_bytes());
    out.extend_from_slice(&(ops.len() as u32).to_le_bytes());
    for op in ops {
        match op {
            BatchOp::Put { cf_id, key, value } => {
                if *cf_id == 0 {
                    out.push(ValueType::Value as u8);
                } else {
                    out.push(ValueType::ColumnFamilyValue as u8);
                    put_varint32(&mut out, *cf_id);
                }
                put_length_prefixed_slice(&mut out, key);
                put_length_prefixed_slice(&mut out, value);
            }
            BatchOp::Delete { cf_id, key } => {
                if *cf_id == 0 {
                    out.push(ValueType::Deletion as u8);
                } else {
                    out.push(ValueType::ColumnFamilyDeletion as u8);
                    put_varint32(&mut out, *cf_id);
                }
                put_length_prefixed_slice(&mut out, key);
            }
            BatchOp::DeleteRange { cf_id, start, end } => {
                if *cf_id == 0 {
                    out.push(ValueType::RangeDeletion as u8);
                } else {
                    out.push(ValueType::ColumnFamilyRangeDeletion as u8);
                    put_varint32(&mut out, *cf_id);
                }
                put_length_prefixed_slice(&mut out, start);
                put_length_prefixed_slice(&mut out, end);
            }
        }
    }
    out
}

#[derive(Debug, Clone)]
pub enum MemValue {
    Value(Vec<u8>),
    Deletion,
}

#[derive(Debug, Default)]
pub struct MemTable {
    pub entries: BTreeMap<InternalKey, MemValue>,
    pub range_dels: Vec<RangeTombstone>,
}

/// Decoded `WriteBatch` operation with its assigned sequence number.
pub(crate) struct SequencedOp {
    pub seqno: u64,
    pub op: BatchOp,
}

/// Decodes a single RocksDB `WriteBatch` payload completely before any caller mutates
/// memtables, ensuring a corrupt batch never leaves partial ops applied.
pub(crate) fn decode_write_batch(rec: &[u8]) -> Result<Vec<SequencedOp>> {
    if rec.len() < WRITE_BATCH_HEADER_SIZE {
        return Err(Error::Corruption(
            "wal: WriteBatch shorter than 12 bytes".into(),
        ));
    }
    let mut seqno = u64::from_le_bytes(rec[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(rec[8..12].try_into().unwrap());
    let mut input = &rec[WRITE_BATCH_HEADER_SIZE..];
    let mut ops = Vec::with_capacity((count as usize).min(1024));

    for _ in 0..count {
        if input.is_empty() {
            return Err(Error::Corruption("wal: truncated WriteBatch record".into()));
        }
        let tag = ValueType::from_u8(input[0]);
        input = &input[1..];

        let op = match tag {
            ValueType::ColumnFamilyValue => {
                let cf_id = get_varint32(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad cf id".into()))?;
                let key = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad put key".into()))?;
                let val = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad put val".into()))?;
                BatchOp::Put {
                    cf_id,
                    key: key.to_vec(),
                    value: val.to_vec(),
                }
            }
            ValueType::Value => {
                let key = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad put key".into()))?;
                let val = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad put val".into()))?;
                BatchOp::Put {
                    cf_id: 0,
                    key: key.to_vec(),
                    value: val.to_vec(),
                }
            }
            ValueType::ColumnFamilyDeletion | ValueType::ColumnFamilySingleDeletion => {
                let cf_id = get_varint32(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad del cf id".into()))?;
                let key = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad del key".into()))?;
                BatchOp::Delete {
                    cf_id,
                    key: key.to_vec(),
                }
            }
            ValueType::Deletion | ValueType::SingleDeletion => {
                let key = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad del key".into()))?;
                BatchOp::Delete {
                    cf_id: 0,
                    key: key.to_vec(),
                }
            }
            ValueType::ColumnFamilyRangeDeletion => {
                let cf_id = get_varint32(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad range_del cf id".into()))?;
                let start = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad range_del start".into()))?;
                let end = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad range_del end".into()))?;
                BatchOp::DeleteRange {
                    cf_id,
                    start: start.to_vec(),
                    end: end.to_vec(),
                }
            }
            ValueType::RangeDeletion => {
                let start = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad range_del start".into()))?;
                let end = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad range_del end".into()))?;
                BatchOp::DeleteRange {
                    cf_id: 0,
                    start: start.to_vec(),
                    end: end.to_vec(),
                }
            }
            ValueType::LogData => {
                let _ = get_length_prefixed_slice(&mut input)
                    .ok_or_else(|| Error::Corruption("wal: bad log_data".into()))?;
                // LogData does not consume a sequence number.
                continue;
            }
            other => {
                return Err(Error::Unsupported(format!(
                    "wal: unsupported WriteBatch record type {other:?}"
                )));
            }
        };

        ops.push(SequencedOp { seqno, op });
        seqno += 1;
    }

    Ok(ops)
}

pub(crate) fn apply_op_to_memtable(memtable: &mut MemTable, seqno: u64, op: &BatchOp) {
    match op {
        BatchOp::Put { key, value, .. } => {
            memtable.entries.insert(
                InternalKey::new(key.clone(), seqno, ValueType::Value),
                MemValue::Value(value.clone()),
            );
        }
        BatchOp::Delete { key, .. } => {
            memtable.entries.insert(
                InternalKey::new(key.clone(), seqno, ValueType::Deletion),
                MemValue::Deletion,
            );
        }
        BatchOp::DeleteRange { start, end, .. } => {
            memtable.range_dels.push(RangeTombstone {
                start: start.clone(),
                end: end.clone(),
                seqno,
            });
        }
    }
}

/// Replays one WAL file into `memtable`, keeping only ops targeting `target_cf`.
///
/// Tolerates a physically truncated trailing record at EOF.
pub fn replay_wal_file(
    data: &[u8],
    target_cf: u32,
    memtable: &mut MemTable,
    max_seqno: &mut u64,
) -> Result<()> {
    let records = log::read_records(data, true)?;
    for rec in records {
        let ops = decode_write_batch(&rec)?;
        for seq_op in ops {
            let cf_id = match &seq_op.op {
                BatchOp::Put { cf_id, .. }
                | BatchOp::Delete { cf_id, .. }
                | BatchOp::DeleteRange { cf_id, .. } => *cf_id,
            };
            if cf_id == target_cf {
                apply_op_to_memtable(memtable, seq_op.seqno, &seq_op.op);
            }
            if seq_op.seqno > *max_seqno {
                *max_seqno = seq_op.seqno;
            }
        }
    }
    Ok(())
}
