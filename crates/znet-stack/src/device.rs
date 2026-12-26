//! 把「一批 IP 报文」包装成 smoltcp 的 `phy::Device`。
//!
//! 数据面是异步的（读 TUN / 写 TUN），smoltcp 是同步的（`poll` 时收发），
//! 这一层就是两者之间的桥：`push_rx` 放入收到的包，`poll` 后 `pop_tx` 取走待发。
//!
//! 队列有上限：TUN 场景宁可丢包让 TCP 重传，也不要无界增长把内存吃光。

use std::collections::VecDeque;

use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

/// 默认 MTU，与常见 utun / Wintun 一致。
pub const DEFAULT_MTU: usize = 1500;

/// RX / TX 队列深度上限。
pub(crate) const MAX_QUEUE: usize = 1024;

/// 基于队列的 smoltcp 设备。
#[derive(Debug)]
pub struct QueueDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
    max_queue: usize,
}

impl QueueDevice {
    pub fn new() -> Self {
        Self::with_mtu(DEFAULT_MTU)
    }

    pub fn with_mtu(mtu: usize) -> Self {
        Self::with_mtu_and_queue(mtu, MAX_QUEUE)
    }

    pub fn with_mtu_and_queue(mtu: usize, max_queue: usize) -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
            max_queue,
        }
    }

    pub fn with_limits(limits: crate::StackLimits) -> Self {
        Self::with_mtu_and_queue(DEFAULT_MTU, limits.device_queue_depth)
    }

    pub fn queue_depth(&self) -> usize {
        self.max_queue
    }

    /// 收到一个来自 TUN 的 IP 报文。
    pub fn push_rx(&mut self, packet: Vec<u8>) {
        if self.rx.len() < self.max_queue {
            self.rx.push_back(packet);
        }
    }

    /// 取出一个待写回 TUN 的 IP 报文。
    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    pub fn rx_len(&self) -> usize {
        self.rx.len()
    }

    pub fn tx_len(&self) -> usize {
        self.tx.len()
    }

    pub fn mtu(&self) -> usize {
        self.mtu
    }
}

impl Default for QueueDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl Device for QueueDevice {
    type RxToken<'a> = RxBuf;
    type TxToken<'a> = TxBuf<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= self.max_queue {
            return None;
        }
        let packet = self.rx.pop_front()?;
        // 借用已拆分：rx 出栈后，tx 的可变借用可以同时交给写 token。
        Some((RxBuf(packet), TxBuf(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < self.max_queue).then_some(TxBuf(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        // TUN 传裸 IP 报文，没有以太网头。
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// 收到的 IP 报文。
pub struct RxBuf(Vec<u8>);

impl RxToken for RxBuf {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

/// 待发送的 IP 报文写入点。
pub struct TxBuf<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for TxBuf<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let ret = f(&mut buf);
        self.0.push_back(buf);
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_reports_ip_medium_and_mtu() {
        let device = QueueDevice::new();
        let caps = device.capabilities();
        assert_eq!(caps.medium, Medium::Ip);
        assert_eq!(caps.max_transmission_unit, DEFAULT_MTU);
    }

    #[test]
    fn rx_is_fifo_and_bounded() {
        let mut device = QueueDevice::new();
        for i in 0..(MAX_QUEUE + 8) {
            device.push_rx(vec![i as u8]);
        }
        assert_eq!(device.rx_len(), MAX_QUEUE);
    }

    #[test]
    fn full_tx_stops_issuing_tokens() {
        let mut device = QueueDevice::new();
        device.tx.resize(MAX_QUEUE, Vec::new());
        device.push_rx(vec![1]);
        assert!(device.transmit(Instant::ZERO).is_none());
        assert!(device.receive(Instant::ZERO).is_none());
        assert_eq!(device.rx_len(), 1);
    }

    #[test]
    fn tx_can_be_drained_after_transmit() {
        let mut device = QueueDevice::new();
        {
            let token = device.transmit(Instant::from_millis(0)).unwrap();
            token.consume(3, |buf| buf.copy_from_slice(b"abc"));
        }
        assert_eq!(device.tx_len(), 1);
        assert_eq!(device.pop_tx().as_deref(), Some(&b"abc"[..]));
        assert_eq!(device.tx_len(), 0);
    }

    #[test]
    fn custom_queue_bounds_both_directions() {
        let mut device = QueueDevice::with_mtu_and_queue(1280, 2);
        for _ in 0..3 {
            device.push_rx(vec![1]);
        }
        assert_eq!(device.rx_len(), 2);
        for _ in 0..2 {
            device.transmit(Instant::ZERO).unwrap().consume(1, |_| ());
        }
        assert_eq!(device.tx_len(), 2);
        assert!(device.transmit(Instant::ZERO).is_none());
        assert!(device.receive(Instant::ZERO).is_none());
    }
}
