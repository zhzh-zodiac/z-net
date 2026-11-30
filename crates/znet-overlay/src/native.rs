//! `easytier-native` feature：进程内 `easytier-core` 的接入点与**实测结论**。
//!
//! 本模块当前仍是显式「未接线」（[`NativeDataPlane::is_wired`] 恒为 `false`），
//! 但其中的结论全部来自本机实测，不是猜测。锁定版本：
//!
//! | 项 | 值 |
//! | --- | --- |
//! | tag | `v2.7.1`（2.7.x 最新稳定） |
//! | commit | `0d9c52b169dc2112687ddefcf571cd01d383193c` |
//! | 上游 MSRV / edition | `1.95` / `2024` |
//! | 实机 rustc | `1.97.1` |
//!
//! # 实测 1：能不能编过
//!
//! 结论：**能编过**。在 `v2.7.1` 全量源码上执行
//!
//! ```text
//! PROTOC=/path/to/protoc PROTOC_INCLUDE=/path/to/include \
//!   cargo build -p easytier --no-default-features --features "smoltcp,management,ring-crypto"
//! ```
//!
//! macOS arm64 / rustc 1.97.1 下 **9 分 04 秒**编译成功（`Finished dev profile`）。
//! `smoltcp` 即 `easytier-core/proxy-smoltcp-stack`，`--no-default-features` 关掉了
//! `tun`，因此这是「`no-tun` + 虚拟栈」组合的真实可用性证据。
//!
//! 但有两个**构建期**外部前提，缺一即失败：
//!
//! 1. **`protoc` 必须在 `PATH` 上**：`easytier-proto` 用 `prost-build` 生成代码，
//!    上游只在 Windows 的 `build.rs` 里自动下载 protoc，非 Windows 直接依赖系统 protoc。
//!    本机默认没有 `protoc`（`which protoc` 失败），实测时是临时解压官方
//!    `protoc-27.3-osx-aarch_64` 并用 `PROTOC` / `PROTOC_INCLUDE` 指过去的。
//! 2. 上游 workspace 声明 `edition = 2024` / `rust-version = 1.95`：本 workspace 声明
//!    `1.85` 并不会阻止依赖编译（cargo 不按依赖的 MSRV 裁剪），但实际工具链必须
//!    ≥1.95，且拉入的依赖树会让 `cargo test -p znet-overlay` 从秒级变成分钟级。
//!
//! # 实测 2：虚拟 Socket 的 API 在哪
//!
//! 架构文档里的 `DATA_PLANE_ABI` 在 2.7.1 里**不是** `extern "C"` 函数，而分成两层：
//!
//! - **纯 Rust 层**（可直接调用，无 `unsafe`）：
//!   `easytier_core::instance::manager::InstanceManager` 上的
//!   `data_plane_tcp_connect(instance_id, SocketAddr, Duration)` /
//!   `data_plane_tcp_bind(instance_id, local_port, Duration)` /
//!   `data_plane_udp_bind(instance_id, local_port, Duration)`，
//!   返回 `gateway::DataPlaneTcpStream` / `DataPlaneTcpListener` / `DataPlaneUdpSocket`，
//!   均由 `easytier-core` 的 feature `proxy-smoltcp-stack` 门控。
//! - **C ABI 层**：`easytier-contrib/easytier-ffi` 的 `data_plane_*_submit` /
//!   `data_plane_completion_wait` 等（feature `ffi-dataplane`），供 Swift/ObjC 使用。
//!
//! # 实测 3：为什么本 crate 现在还不能接线
//!
//! 三条**具体**阻塞，均与「只改 `znet-overlay`」这一约束直接相关：
//!
//! 1. **构建期外部依赖 `protoc`**：没有它 `easytier-proto` 的 `build.rs` 直接失败。
//!    这会传染给每个编译本 crate 的人（`cargo test -p znet-overlay` 也要能过），
//!    所以不能把 git 依赖无条件挂上；需要配套的 CI/文档承诺。
//! 2. **C ABI 路线与 `unsafe_code = "forbid"` 冲突**：workspace 的
//!    `[workspace.lints.rust] unsafe_code = "forbid"` 由本 crate 的
//!    `[lints] workspace = true` 继承，任何 `extern "C"` 调用都编不过；
//!    而 `easytier-ffi` 又硬编码 `easytier = { default-features = true }`，
//!    会强制拉入 `tun` / `kcp` / `quic`，与「EasyTier 绝不建网卡」的约束相反。
//! 3. **纯 Rust 路线需要实例句柄**：`data_plane_*` 都要 `instance_id: Uuid`，
//!    必须先通过 `InstanceManager` 建实例（`easytier/src/instance/factory.rs` 里
//!    约 200 行 flags/config 装配），这套启动面应当单独成模块并配集成测试，
//!    不适合塞进本次「子进程提供者 + 测试」的改动范围内。
//!
//! # 因此当前交付什么
//!
//! - 真机可用的路径是 [`crate::subprocess::SubprocessEasyTierProvider`]
//!   （外部进程 + 内置 SOCKS5），功能边界见该模块文档；
//! - 本模块保留完整类型形状，使 `OverlayTransport::new(Arc::new(NativeDataPlane::default()))`
//!   在打开 feature 时仍可编译，并为后续接线留下明确的映射表。
//!
//! # 接线时的映射（已按 2.7.1 源码核对）
//!
//! | z-net 接口 | EasyTier 2.7.1 上游 |
//! | --- | --- |
//! | [`OverlayDataPlane::connect_tcp`] | `InstanceManager::data_plane_tcp_connect(id, dst, timeout)` → `DataPlaneTcpStream` |
//! | [`OverlayDataPlane::listen_tcp`] | `InstanceManager::data_plane_tcp_bind(id, port, timeout)` → `DataPlaneTcpListener` |
//! | [`OverlayDataPlane::bind_udp`] | `InstanceManager::data_plane_udp_bind(id, port, timeout)` → `DataPlaneUdpSocket` |
//! | 生命周期 | `InstanceManager` + `NetworkConfig`（`easytier/src/instance/factory.rs` 的装配路径） |
//! | 对端 / 路由 | `InstanceManager::network_info(id)`（feature `web-client`）或直接读 `Route` 表 |
//!
//! 两条路径都**不得**打开 `tun` 设备（沿用 [`crate::EasyTierConfig::no_tun`]）。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use znet_transport::{BoxDatagram, BoxFuture, BoxStreamAcceptor, BoxStreamConn};

use crate::provider::OverlayDataPlane;

/// 实测锁定的 EasyTier 版本 tag。
pub const EASYTIER_LOCKED_TAG: &str = "v2.7.1";

/// 实测锁定的 EasyTier commit（`v2.7.1`）。
pub const EASYTIER_LOCKED_COMMIT: &str = "0d9c52b169dc2112687ddefcf571cd01d383193c";

/// 实测可编过的 feature 组合（`--no-default-features`，因此不含 `tun`）。
pub const EASYTIER_BUILD_FEATURES: &str = "smoltcp,management,ring-crypto";

/// 进程内接线是否已完成。
pub const NATIVE_WIRED: bool = false;

/// 上游未接入时的统一错误。
fn not_wired(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{what} is not wired to easytier-core {EASYTIER_LOCKED_TAG} yet; \
             use znet_overlay::SubprocessEasyTierProvider for a working data plane, \
             or implement the data_plane_* mapping documented in znet-overlay/src/native.rs"
        ),
    )
}

/// `easytier-native` 数据面占位。
///
/// 保留完整类型形状，使 `OverlayTransport::new(Arc::new(NativeDataPlane::default()))`
/// 在打开 feature 时可直接编译；接线时把内部实现替换成真实的 `data_plane_*` 调用。
#[derive(Default)]
pub struct NativeDataPlane {
    _private: (),
}

impl NativeDataPlane {
    /// 构造占位数据面。
    pub fn new() -> Self {
        Self::default()
    }

    /// 供上层显式检查是否真的接上了上游。
    pub fn is_wired(&self) -> bool {
        NATIVE_WIRED
    }

    /// 以 `Arc<dyn OverlayDataPlane>` 形式提供。
    pub fn into_plane(self) -> Arc<dyn OverlayDataPlane> {
        Arc::new(self)
    }
}

impl OverlayDataPlane for NativeDataPlane {
    fn connect_tcp(&self, _dst: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamConn>> {
        Box::pin(async { Err(not_wired("data_plane_tcp_connect")) })
    }

    fn listen_tcp(&self, _local: SocketAddr) -> BoxFuture<'_, io::Result<BoxStreamAcceptor>> {
        Box::pin(async { Err(not_wired("data_plane_tcp_bind")) })
    }

    fn bind_udp(&self, _local: SocketAddr) -> BoxFuture<'_, io::Result<BoxDatagram>> {
        Box::pin(async { Err(not_wired("data_plane_udp_bind")) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_is_explicitly_not_wired() {
        assert!(!NativeDataPlane::new().is_wired());
        assert!(!NATIVE_WIRED);
    }

    #[test]
    fn locked_revision_is_pinned() {
        // 锁死 commit，避免上游 tag 被移动后行为静默漂移。
        assert_eq!(EASYTIER_LOCKED_TAG, "v2.7.1");
        assert_eq!(EASYTIER_LOCKED_COMMIT.len(), 40);
        assert!(EASYTIER_LOCKED_COMMIT.starts_with("0d9c52b"));
        assert!(!EASYTIER_BUILD_FEATURES.contains("tun"));
    }

    #[tokio::test]
    async fn placeholder_returns_unsupported() {
        let plane = NativeDataPlane::new();
        let err = plane
            .connect_tcp("10.144.0.2:80".parse().unwrap())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("data_plane_tcp_connect"));
        assert!(err.to_string().contains("SubprocessEasyTierProvider"));
    }
}