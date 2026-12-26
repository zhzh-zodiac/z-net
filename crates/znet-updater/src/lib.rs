//! Verified online update transport and staging shared by daemon and CLI.
pub mod http;
pub mod linux_apply;
pub mod manager;
pub mod manifest;
pub mod verify;
mod version;
pub use manager::{Manager, Snapshot, UpdateConfig};
pub use version::Version;
pub type Result<T> = std::result::Result<T, String>;
pub const VERSION: &str = env!("ZNET_BUILD_VERSION");
pub const GIT_SHA: &str = env!("ZNET_BUILD_GIT_SHA");
pub const BUILD_TARGET: &str = env!("ZNET_BUILD_TARGET");
pub const PUBLIC_KEY: &str = env!("ZNET_UPDATER_PUBLIC_KEY");
pub const DEFAULT_FEED: &str =
    "https://github.com/zhzh-zodiac/z-net/releases/latest/download/latest.json";
pub const BETA_FEED: &str = "https://github.com/zhzh-zodiac/z-net/releases/download/beta/beta.json";
