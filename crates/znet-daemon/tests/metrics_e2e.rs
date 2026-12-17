//! 端到端监控与持久化集成测试：
//! 1. 连接注册 -> 原子流量写入 -> 1s 采样 -> 关闭入环 -> API 查询全链路；
//! 2. SQLite WAL 持久化重启恢复；
//! 3. 10,000 随机域名压测与 `_other` 熔断 + TTL / 配额清理验证。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use znet_daemon::api::{handle, Request};
use znet_daemon::conns::ConnectionRecord;
use znet_daemon::metrics::{
    BreakdownSort, MetricDimension, MetricsConfig, MetricsEngine, MetricsStore, ResetTarget,
    TimeRange, TrafficOrigin, OTHER_BUCKET_KEY,
};
use znet_daemon::state::DaemonState;
use znet_platform::LayeredInterfaceBytes;

struct TempDbDir(PathBuf);

impl TempDbDir {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "znet-metrics-e2e-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn end_to_end_connection_metrics_api_and_sqlite_persistence() {
    let dir = TempDbDir::new("persist");
    let db_path = dir.path().join("traffic.db");
    let now_ts = znet_daemon::metrics::engine::now_unix_secs();

    // ---- 第一阶段：启动 daemon 状态、产生活跃与已关闭连接流量并刷盘 ----
    {
        let store = Arc::new(MetricsStore::open(&db_path).unwrap());
        let engine = Arc::new(MetricsEngine::new(MetricsConfig::default(), Some(store)));
        let state = DaemonState::new();
        state.set_metrics(Arc::clone(&engine));

        // 1) 本机发往 api.openai.com 的连接（走 OpenClash / ai 场景 / Cursor 进程）
        let (c1, _) = state.registry().register(
            ConnectionRecord::new("api.openai.com:443")
                .with_protocol("tcp")
                .with_domain("api.openai.com")
                .with_dst_ip("104.18.7.192")
                .with_outbound("OpenClash")
                .with_scene("ai")
                .with_process("Cursor")
                .with_rule("DOMAIN-SUFFIX,openai.com"),
        );
        state.registry().set_dial_latency(c1, 42);
        let h1 = state.registry().metric_handle(c1).unwrap();
        h1.add_up(4_096);
        h1.add_down(32_768);

        // 2) 共享出口对端借用本机 docker-atrust 的连接
        let (c2, _) = state.registry().register(
            ConnectionRecord::new("git.corp.internal:443")
                .with_protocol("tcp")
                .with_domain("git.corp.internal")
                .with_outbound("docker-atrust")
                .with_scene("shared-exit:atrust")
                .with_peer("10.144.0.9"),
        );
        let h2 = state.registry().metric_handle(c2).unwrap();
        h2.add_up(1_024);
        h2.add_down(8_192);

        // 触发 2 次 1s 采样（第 1 次建立网卡基线，第 2 次产生差分速率）
        state.sample_active_connections(now_ts);
        engine.tick_1s(
            now_ts,
            Some(LayeredInterfaceBytes {
                physical_rx: 100_000,
                physical_tx: 20_000,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 5_000,
                easytier_tun_tx: 2_000,
            }),
        );

        h1.add_up(2_048);
        h1.add_down(16_384);
        state.sample_active_connections(now_ts + 1);
        engine.tick_1s(
            now_ts + 1,
            Some(LayeredInterfaceBytes {
                physical_rx: 160_000,
                physical_tx: 30_000,
                znet_tun_rx: 0,
                znet_tun_tx: 0,
                easytier_tun_rx: 15_000,
                easytier_tun_tx: 4_000,
            }),
        );

        // 验证 `conns` API 包含实时字节数、速率、进程与建连耗时
        let conns_resp = handle(&state, &Request::Conns);
        assert!(conns_resp.is_ok());
        let conns = conns_resp.data.unwrap();
        let list = conns.as_array().unwrap();
        assert_eq!(list.len(), 2);
        let first = list.iter().find(|c| c["outbound"] == "OpenClash").unwrap();
        assert_eq!(first["bytes_up"], 6_144);
        assert_eq!(first["bytes_down"], 49_152);
        assert_eq!(first["speed_down_bps"], 16_384);
        assert_eq!(first["process_name"], "Cursor");
        assert_eq!(first["dial_latency_ms"], 42);

        // 验证 `metrics-overview` API
        let ov_resp = handle(
            &state,
            &Request::MetricsOverview {
                series_secs: Some(60),
            },
        );
        assert!(ov_resp.is_ok());
        let ov = ov_resp.data.unwrap();
        assert_eq!(ov["host_physical"]["down_bps"], 60_000);
        assert_eq!(ov["host_physical"]["up_bps"], 10_000);
        assert_eq!(ov["easytier"]["down_bps"], 10_000);
        assert_eq!(ov["proxy_total"]["bytes_down"], 57_344);
        assert_eq!(ov["proxy_shared"]["bytes_down"], 8_192);
        assert_eq!(ov["active_connections"], 2);

        // 关闭连接 c2 -> 应自动进入 `closed-conns` 环形缓冲
        assert!(state.registry().remove(c2));
        let closed_resp = handle(&state, &Request::ClosedConns { limit: Some(10) });
        assert!(closed_resp.is_ok());
        let closed = closed_resp.data.unwrap();
        assert_eq!(closed.as_array().unwrap().len(), 1);
        assert_eq!(closed[0]["peer"], "10.144.0.9");
        assert_eq!(closed[0]["bytes_down"], 8_192);

        // 验证按根域名与进程聚合的 `metrics-breakdown`
        let dom_resp = handle(
            &state,
            &Request::MetricsBreakdown {
                dim: MetricDimension::RootDomain,
                range: TimeRange::Session,
                origin: Some("local".into()),
                outbound: None,
                limit: Some(20),
                sort: BreakdownSort::Total,
            },
        );
        assert!(dom_resp.is_ok());
        let dom = dom_resp.data.unwrap();
        assert_eq!(dom["items"][0]["key"], "openai.com");
        assert_eq!(dom["items"][0]["bytes_down"], 49_152);

        // 优雅刷盘到 SQLite
        engine.flush_to_store(now_ts + 2).unwrap();
    }

    // ---- 第二阶段：模拟 daemon 重启，重新打开同一 traffic.db 验证数据持久化 ----
    {
        let store = Arc::new(MetricsStore::open(&db_path).unwrap());
        let engine = Arc::new(MetricsEngine::new(MetricsConfig::default(), Some(store)));
        let state = DaemonState::new();
        state.set_metrics(Arc::clone(&engine));

        // 今日排行应直接从 SQLite 恢复重启前的流量
        let ob_resp = handle(
            &state,
            &Request::MetricsBreakdown {
                dim: MetricDimension::Outbound,
                range: TimeRange::Today,
                origin: None,
                outbound: None,
                limit: Some(20),
                sort: BreakdownSort::Total,
            },
        );
        assert!(ob_resp.is_ok());
        let items = ob_resp.data.unwrap()["items"].as_array().unwrap().clone();
        let oc = items.iter().find(|i| i["key"] == "OpenClash").unwrap();
        assert_eq!(oc["bytes_down"], 49_152);
        assert_eq!(oc["billing_bytes_down"], 49_152);

        // 单条线路重置计费计数器，仅清零 billing，不破坏历史报表
        let reset_resp = handle(
            &state,
            &Request::MetricsReset {
                target: ResetTarget::OutboundCounter,
                key: Some("OpenClash".into()),
            },
        );
        assert!(reset_resp.is_ok());

        let ob_after = handle(
            &state,
            &Request::MetricsBreakdown {
                dim: MetricDimension::Outbound,
                range: TimeRange::Today,
                origin: None,
                outbound: None,
                limit: Some(20),
                sort: BreakdownSort::Total,
            },
        )
        .data
        .unwrap();
        let oc_after = ob_after["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["key"] == "OpenClash")
            .unwrap();
        assert_eq!(oc_after["billing_bytes_down"], 0);
        assert_eq!(oc_after["bytes_down"], 49_152);

        // 验证 `metrics-config-set` 隐私开关热更新
        let cfg_resp = handle(
            &state,
            &Request::MetricsConfigSet {
                enabled: None,
                record_domains: Some(false),
                record_processes: Some(false),
                minutely_retention_hours: Some(12),
                hourly_retention_days: None,
                daily_retention_days: None,
                max_db_size_mb: Some(30),
            },
        );
        assert!(cfg_resp.is_ok());
        let updated = state.metrics().config();
        assert!(!updated.record_domains);
        assert!(!updated.record_processes);
        assert_eq!(updated.minutely_retention_hours, 12);
        assert_eq!(updated.max_db_size_mb, 30);
    }
}

#[test]
fn stress_10k_random_domains_and_maintenance_keeps_memory_and_db_bounded() {
    let dir = TempDbDir::new("stress");
    let db_path = dir.path().join("stress.db");
    let store = Arc::new(MetricsStore::open(&db_path).unwrap());
    let cfg = MetricsConfig {
        max_db_size_mb: 50,
        ..Default::default()
    };
    let engine = Arc::new(MetricsEngine::new(cfg, Some(store)));
    let now_ts = znet_daemon::metrics::engine::now_unix_secs();

    for i in 0..10_000u64 {
        let meta = znet_daemon::metrics::engine::ConnDimMeta {
            target: format!("d{i}.shard-{}.example.org:443", i % 500),
            domain: Some(format!("d{i}.shard-{}.example.org", i % 500)),
            outbound: Some("DIRECT".into()),
            origin: TrafficOrigin::Local,
            ..Default::default()
        };
        engine.record_connection_bytes(&meta, 64, 256 + (i % 1024), now_ts);
    }

    // 跨小时推进触发 Top-200 落盘压缩，再执行维护清理
    engine.tick_1s(now_ts + 3601, None);
    engine.run_maintenance(now_ts + 3601).unwrap();

    let ov = engine.overview(now_ts + 3601, 60, 0);
    // DB 体积远低于 50MB 上限（通常 < 1MB）
    assert!(ov.db_size_bytes < 5 * 1024 * 1024);

    let bd = engine.breakdown(
        &znet_daemon::metrics::BreakdownQuery {
            dim: MetricDimension::Domain,
            range: TimeRange::Today,
            origin: None,
            outbound: None,
            limit: 0,
            sort: BreakdownSort::Total,
        },
        now_ts + 3601,
        &Default::default(),
    );
    // 落盘后只保留 Top-200 + `_other`
    assert!(bd.items.len() <= 201);
    assert!(bd.items.iter().any(|item| item.key == OTHER_BUCKET_KEY));
    assert_eq!(bd.total_bytes_up, 10_000 * 64);
}
