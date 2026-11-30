//! AnyTLS 填充方案（`PROTOCOLS.md §25.6` 的等价实现）。
//!
//! 方案是文本，每行 `包序号=规格`：
//!
//! ```text
//! stop=8
//! 0=30-30
//! 1=100-400
//! 2=400-500,c,500-1000
//! ```
//!
//! - `a-b` 表示**一条记录的总长度**（含 7 字节帧头），区间内随机；
//! - `c` 是检查点：只有前面仍有 payload 才继续；
//! - 包序号 `pkt >= stop` 后不再填充。
//!
//! 默认方案与参考实现（`rea-proto-anytls`）逐字一致——`padding-md5` 要能对上，
//! 否则服务端会再下发一份方案，多一轮往返。

use std::collections::BTreeMap;

/// 检查点标记。
pub const CHECK_MARK: i64 = -1;

/// 默认填充方案。
pub const DEFAULT_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// 一条填充步骤。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// 目标记录总长度（含 7 字节头）。
    Target(u16),
    /// 检查点。
    Check,
}

/// 解析后的填充方案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingScheme {
    raw: Vec<u8>,
    md5: String,
    stop: u32,
    steps: BTreeMap<u32, Vec<Step>>,
}

impl PaddingScheme {
    /// 解析方案文本；缺少 `stop=` 视为非法。
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(raw).ok()?;
        let mut stop = None;
        let mut steps: BTreeMap<u32, Vec<Step>> = BTreeMap::new();

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            let value = value.trim();
            if key == "stop" {
                stop = Some(value.parse::<u32>().ok()?);
                continue;
            }
            let pkt = key.parse::<u32>().ok()?;
            let mut list = Vec::new();
            for item in value.split(',') {
                let item = item.trim();
                if item == "c" {
                    list.push(Step::Check);
                    continue;
                }
                let (lo, hi) = item.split_once('-')?;
                let lo: i64 = lo.trim().parse().ok()?;
                let hi: i64 = hi.trim().parse().ok()?;
                let (lo, hi) = if lo > hi { (hi, lo) } else { (lo, hi) };
                if lo <= 0 || hi <= 0 {
                    continue;
                }
                let size = if lo == hi {
                    lo
                } else {
                    // 参考实现取半开区间 [lo, hi)；填充长度不是安全边界，
                    // 用时间熵即可，不必为此引入 rand。
                    lo + pseudo_random(hi - lo)
                };
                if let Ok(size) = u16::try_from(size) {
                    list.push(Step::Target(size));
                }
            }
            steps.insert(pkt, list);
        }

        Some(Self {
            raw: raw.to_vec(),
            md5: md5_hex(raw),
            stop: stop?,
            steps,
        })
    }

    /// 默认方案。
    pub fn default_scheme() -> Self {
        Self::parse(DEFAULT_SCHEME.as_bytes()).expect("内置填充方案必须可解析")
    }

    /// 方案原文。
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// 方案原文的 MD5 十六进制（与服务端比对）。
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// 超过该包序号不再填充。
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// 第 `pkt` 个包的填充规格。
    pub fn steps_for(&self, pkt: u32) -> &[Step] {
        self.steps.get(&pkt).map(Vec::as_slice).unwrap_or(&[])
    }

    /// 建连首包的填充字节数。
    pub fn initial_padding_len(&self) -> u16 {
        match self.steps_for(0).first() {
            Some(Step::Target(size)) => *size,
            _ => 0,
        }
    }
}

/// 用时间与地址熵做伪随机，只影响填充长度。
fn pseudo_random(n: i64) -> i64 {
    if n <= 1 {
        return 0;
    }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    seed ^= (&seed as *const u64 as usize) as u64;
    seed = seed
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    ((seed >> 33) as i64) % n
}

/// MD5 十六进制摘要。
///
/// 只用于和参考实现比对填充方案，不承担任何安全职责；
/// 为省一个依赖，这里自带一份 RFC 1321 实现。
pub fn md5_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(32);
    for byte in md5(data) {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// MD5 摘要。
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    let mut k = [0u32; 64];
    for (i, slot) in k.iter_mut().enumerate() {
        *slot = ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32;
    }

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, slot) in m.iter_mut().enumerate() {
            *slot = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(k[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..].copy_from_slice(&d0.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_matches_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[test]
    fn default_scheme_parses_and_has_the_documented_shape() {
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.initial_padding_len(), 30);
        assert_eq!(scheme.md5().len(), 32);
        assert_eq!(scheme.steps_for(2)[1], Step::Check);
        assert!(scheme.steps_for(9).is_empty());
        match scheme.steps_for(2)[0] {
            Step::Target(size) => assert!((400..500).contains(&size)),
            other => panic!("第 2 包首项应为范围目标，实际 {other:?}"),
        }
    }

    #[test]
    fn scheme_without_stop_is_rejected() {
        assert!(PaddingScheme::parse(b"0=30-30").is_none());
    }

    #[test]
    fn fixed_size_entries_are_exact() {
        let scheme = PaddingScheme::parse(b"stop=2\n0=30-30\n1=9-9").unwrap();
        assert_eq!(scheme.steps_for(1), &[Step::Target(9)]);
    }
}