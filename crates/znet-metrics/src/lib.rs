//! 实时网络监控与流量统计引擎（L0 无锁原子计数 + L1 内存有界聚合 + L2 SQLite WAL 分层存储）。
//!
//! 模块划分：
//! - [`znet_telemetry`]：配置、热路径原子计数器、统一查询/快照 DTO、域名归并辅助函数；
//! - [`store`]：SQLite WAL 持久化、分钟/小时/天三级分桶、批量刷盘、TTL 清理、磁盘配额保护；
//! - [`engine`]：1s 采样器、120s 波形 RingBuffer、已关闭连接环形缓冲、高基数 `_other` 熔断。

pub mod engine;
pub mod store;

pub use engine::MetricsEngine;
pub use store::MetricsStore;
pub use znet_telemetry::*;
