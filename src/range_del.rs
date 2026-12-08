//! Range tombstone model (`delete_range_cf`) for point lookup, scan filtering,
//! and compaction fragmentation/coalescing.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeTombstone {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub seqno: u64,
}

impl RangeTombstone {
    #[inline]
    pub fn covers(&self, user_key: &[u8]) -> bool {
        user_key >= self.start.as_slice() && user_key < self.end.as_slice()
    }
}

/// Returns the highest sequence number of any range tombstone covering `user_key`.
pub fn max_covering_seqno(tombstones: &[RangeTombstone], user_key: &[u8]) -> Option<u64> {
    tombstones
        .iter()
        .filter(|t| t.covers(user_key))
        .map(|t| t.seqno)
        .max()
}

/// Sorted, non-overlapping, coalesced range tombstones where each `[start, end)` span carries
/// the maximum covering sequence number across all input tombstones.
///
/// Invariants:
/// - Every span has `start < end`.
/// - For all `i`, `spans[i].end <= spans[i + 1].start`.
/// - Adjacent spans with equal `seqno` are merged into one span.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FragmentedRangeTombstones {
    spans: Vec<RangeTombstone>,
}

impl FragmentedRangeTombstones {
    /// Fragments, deduplicates, and coalesces arbitrary overlapping range tombstones in
    /// `O(T log T)` time using an event sweep line.
    pub fn from_tombstones(tombstones: impl IntoIterator<Item = RangeTombstone>) -> Self {
        let input: Vec<RangeTombstone> =
            tombstones.into_iter().filter(|t| t.start < t.end).collect();
        if input.is_empty() {
            return Self::default();
        }

        // Event: (endpoint_key, is_start, seqno)
        let mut events: Vec<(&[u8], bool, u64)> = Vec::with_capacity(input.len() * 2);
        for t in &input {
            events.push((t.start.as_slice(), true, t.seqno));
            events.push((t.end.as_slice(), false, t.seqno));
        }
        events.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut spans: Vec<RangeTombstone> = Vec::new();
        let mut active: BTreeMap<u64, usize> = BTreeMap::new();
        let mut prev_key: Option<&[u8]> = None;

        let mut i = 0;
        while i < events.len() {
            let key = events[i].0;
            if let Some(pk) = prev_key
                && pk < key
                && let Some((&max_seq, _)) = active.iter().next_back()
            {
                if let Some(last) = spans.last_mut()
                    && last.end.as_slice() == pk
                    && last.seqno == max_seq
                {
                    last.end.clear();
                    last.end.extend_from_slice(key);
                } else {
                    spans.push(RangeTombstone {
                        start: pk.to_vec(),
                        end: key.to_vec(),
                        seqno: max_seq,
                    });
                }
            }

            while i < events.len() && events[i].0 == key {
                let (_, is_start, seqno) = events[i];
                if is_start {
                    *active.entry(seqno).or_insert(0) += 1;
                } else if let Some(count) = active.get_mut(&seqno) {
                    if *count <= 1 {
                        active.remove(&seqno);
                    } else {
                        *count -= 1;
                    }
                }
                i += 1;
            }
            prev_key = Some(key);
        }

        Self { spans }
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn spans(&self) -> &[RangeTombstone] {
        &self.spans
    }

    /// Point lookup in `O(log T)` time.
    #[inline]
    pub fn max_covering_seqno(&self, user_key: &[u8]) -> Option<u64> {
        let pos = self.spans.partition_point(|t| t.end.as_slice() <= user_key);
        let span = self.spans.get(pos)?;
        if span.start.as_slice() <= user_key {
            Some(span.seqno)
        } else {
            None
        }
    }

    /// Returns a two-pointer cursor for `O(K + T)` sweeps over sorted user keys.
    #[inline]
    pub fn cursor(&self) -> RangeTombstoneCursor<'_> {
        RangeTombstoneCursor {
            spans: &self.spans,
            idx: 0,
        }
    }

    /// Returns whether any tombstone span overlaps the inclusive key bounds `[lo, hi]`
    /// (including touching `end == lo` when `include_touching_end` is true).
    pub fn overlaps_bounds(&self, lo: &[u8], hi: &[u8], include_touching_end: bool) -> bool {
        let pos = if include_touching_end {
            self.spans.partition_point(|t| t.end.as_slice() < lo)
        } else {
            self.spans.partition_point(|t| t.end.as_slice() <= lo)
        };
        let Some(span) = self.spans.get(pos) else {
            return false;
        };
        span.start.as_slice() <= hi
    }

    /// Clips all overlapping spans to `[lower, upper)` (`None` = unbounded).
    /// Guarantees every returned tombstone satisfies `start < end`, `start >= lower` (if any),
    /// and `end <= upper` (if any).
    pub fn clip_to_range(&self, lower: Option<&[u8]>, upper: Option<&[u8]>) -> Vec<RangeTombstone> {
        if self.spans.is_empty() {
            return Vec::new();
        }
        if let (Some(lo), Some(hi)) = (lower, upper)
            && lo >= hi
        {
            return Vec::new();
        }
        let start_idx = match lower {
            Some(lo) => self.spans.partition_point(|t| t.end.as_slice() <= lo),
            None => 0,
        };
        let mut out = Vec::new();
        for span in &self.spans[start_idx..] {
            if let Some(hi) = upper
                && span.start.as_slice() >= hi
            {
                break;
            }
            let c_start = match lower {
                Some(lo) if lo > span.start.as_slice() => lo,
                _ => span.start.as_slice(),
            };
            let c_end = match upper {
                Some(hi) if hi < span.end.as_slice() => hi,
                _ => span.end.as_slice(),
            };
            if c_start < c_end {
                out.push(RangeTombstone {
                    start: c_start.to_vec(),
                    end: c_end.to_vec(),
                    seqno: span.seqno,
                });
            }
        }
        out
    }
}

/// Amortized `O(1)` per-key range-tombstone lookup cursor for keys visited in ascending order.
pub struct RangeTombstoneCursor<'a> {
    spans: &'a [RangeTombstone],
    idx: usize,
}

impl<'a> RangeTombstoneCursor<'a> {
    #[inline]
    pub fn max_covering_seqno(&mut self, user_key: &[u8]) -> Option<u64> {
        while self.idx < self.spans.len() && self.spans[self.idx].end.as_slice() <= user_key {
            self.idx += 1;
        }
        let span = self.spans.get(self.idx)?;
        if span.start.as_slice() <= user_key {
            Some(span.seqno)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(start: &[u8], end: &[u8], seqno: u64) -> RangeTombstone {
        RangeTombstone {
            start: start.to_vec(),
            end: end.to_vec(),
            seqno,
        }
    }

    #[test]
    fn fragments_overlapping_and_coalesces_duplicates_and_adjacents() {
        let raw = vec![
            rt(b"a", b"z", 5),
            rt(b"a", b"z", 5),  // exact duplicate
            rt(b"c", b"m", 10), // higher seqno nested inside
            rt(b"m", b"p", 10), // adjacent same seqno -> should coalesce to [c, p)
            rt(b"e", b"g", 3),  // lower seqno shadowed by 10
            rt(b"x", b"x", 99), // degenerate empty -> dropped
            rt(b"z", b"a", 99), // inverted -> dropped
        ];
        let frag = FragmentedRangeTombstones::from_tombstones(raw.clone());
        assert_eq!(
            frag.spans(),
            &[rt(b"a", b"c", 5), rt(b"c", b"p", 10), rt(b"p", b"z", 5),]
        );

        let mut cursor = frag.cursor();
        for ch in b'0'..=b'~' {
            let k = [ch];
            let expected = max_covering_seqno(&raw, &k);
            assert_eq!(frag.max_covering_seqno(&k), expected, "point lookup {ch}");
            assert_eq!(
                cursor.max_covering_seqno(&k),
                expected,
                "cursor lookup {ch}"
            );
        }
    }

    #[test]
    fn clip_to_range_partitions_without_loss_or_overlap() {
        let frag =
            FragmentedRangeTombstones::from_tombstones(vec![rt(b"a", b"z", 7), rt(b"e", b"m", 12)]);
        let p0 = frag.clip_to_range(None, Some(b"g"));
        let p1 = frag.clip_to_range(Some(b"g"), Some(b"p"));
        let p2 = frag.clip_to_range(Some(b"p"), None);

        assert_eq!(p0, vec![rt(b"a", b"e", 7), rt(b"e", b"g", 12)]);
        assert_eq!(p1, vec![rt(b"g", b"m", 12), rt(b"m", b"p", 7)]);
        assert_eq!(p2, vec![rt(b"p", b"z", 7)]);

        // Re-fragmenting the union of clipped shards recovers the exact original spans.
        let mut combined = Vec::new();
        combined.extend(p0);
        combined.extend(p1);
        combined.extend(p2);
        let healed = FragmentedRangeTombstones::from_tombstones(combined);
        assert_eq!(healed, frag);
    }
}
