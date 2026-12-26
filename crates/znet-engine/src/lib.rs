//! Single-TUN packet processing. The caller owns I/O and scheduling.
pub mod classifier;
pub mod dns;
pub mod engine;
pub mod limits;
#[cfg(feature = "gateway")]
pub mod wireguard;
pub use classifier::*;
pub use dns::*;
pub use engine::*;
pub use limits::*;
#[cfg(feature = "gateway")]
pub use wireguard::*;
#[cfg(test)]
mod tests;
