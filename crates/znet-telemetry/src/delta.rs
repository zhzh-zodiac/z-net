use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// 流量增量快照。序号与累计覆盖数由环写入，跨引擎重启用 engine_id 区分。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficDeltaRecord {
    pub seq: u64,
    pub engine_id: u64,
    pub ts_secs: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub dropped_records: u64,
}

/// 单写者内存环。预分配固定容量，读取快照不会移除记录。
#[derive(Debug)]
pub struct TrafficDeltaRing {
    records: VecDeque<TrafficDeltaRecord>,
    capacity: usize,
    seq: u64,
    dropped_records: u64,
}

impl TrafficDeltaRing {
    /// 容量为零时只计数，所有增量均记为丢弃。
    pub fn new(capacity: usize) -> Self {
        Self {
            records: VecDeque::with_capacity(capacity),
            capacity,
            seq: 0,
            dropped_records: 0,
        }
    }

    /// 序号从 1 开始，按写入顺序递增，与时钟回拨无关。
    pub fn push(&mut self, engine_id: u64, ts_secs: u64, bytes_up: u64, bytes_down: u64) {
        self.seq = self.seq.checked_add(1).expect("traffic sequence exhausted");
        if self.records.len() == self.capacity {
            self.dropped_records += 1;
            if self.capacity == 0 {
                return;
            }
            self.records.pop_front();
        }
        self.records.push_back(TrafficDeltaRecord {
            seq: self.seq,
            engine_id,
            ts_secs,
            bytes_up,
            bytes_down,
            dropped_records: self.dropped_records,
        });
    }

    pub fn dropped_records(&self) -> u64 {
        self.dropped_records
    }

    /// 从最早保留的增量开始遍历。
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &TrafficDeltaRecord> {
        self.records.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrites_oldest_without_reordering_or_growing() {
        let mut ring = TrafficDeltaRing::new(2);
        let allocated = ring.records.capacity();
        for i in 1..=6 {
            ring.push(42, 10 - i, i, 2 * i);
            assert_eq!(ring.dropped_records(), i.saturating_sub(2));
        }
        assert_eq!(ring.records.capacity(), allocated);
        assert_eq!(
            ring.iter().copied().collect::<Vec<_>>(),
            [
                TrafficDeltaRecord {
                    seq: 5,
                    engine_id: 42,
                    ts_secs: 5,
                    bytes_up: 5,
                    bytes_down: 10,
                    dropped_records: 3
                },
                TrafficDeltaRecord {
                    seq: 6,
                    engine_id: 42,
                    ts_secs: 4,
                    bytes_up: 6,
                    bytes_down: 12,
                    dropped_records: 4
                },
            ]
        );
    }

    #[test]
    fn zero_capacity_counts_drops_without_storing() {
        let mut ring = TrafficDeltaRing::new(0);
        ring.push(1, 2, 3, 4);
        assert_eq!(ring.iter().len(), 0);
        assert_eq!(ring.dropped_records(), 1);
    }
}
