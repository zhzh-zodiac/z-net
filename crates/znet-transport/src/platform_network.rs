use std::io;

/// Platform hooks for protecting outbound sockets and observing network changes.
pub trait PlatformNetwork: Send + Sync {
    fn network_generation(&self) -> u64 {
        0
    }
    fn protect_raw_fd(&self, _fd: i32) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPlatformNetwork;

impl PlatformNetwork for NoopPlatformNetwork {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_is_object_safe_and_succeeds() {
        let platform: &dyn PlatformNetwork = &NoopPlatformNetwork;
        assert_eq!(platform.network_generation(), 0);
        assert!(platform.protect_raw_fd(-1).is_ok());
    }
}
