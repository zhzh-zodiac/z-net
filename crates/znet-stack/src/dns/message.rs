//! 标准 DNS 报文的 A / AAAA 编解码。
//!
//! 只覆盖 fake-ip 需要的子集：解析单问题查询、构造带 0/1 条答案的响应。
//! 刻意不引入 `trust-dns` / `hickory` 这类完整 DNS 库——客户端只需要
//! 「把 A 查询回答成假 IP」这一条路径，多一个依赖就多一份维护面。
//!
//! 名字解析支持压缩指针（0xC0），因为真实客户端（尤其是 glibc）在
//! 重复查询时会带指针；但**生成响应时不压缩**，避免自己写出越界指针。

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::StackError;

/// DNS 头长度。
pub const DNS_HEADER_LEN: usize = 12;
/// A 记录。
pub const TYPE_A: u16 = 1;
/// AAAA 记录。
pub const TYPE_AAAA: u16 = 28;
/// IN 类。
pub const CLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
/// 成功。
pub const RCODE_NOERROR: u16 = 0;
/// 报文格式错误。
pub const RCODE_FORMAT_ERROR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
/// 域名不存在。
pub const RCODE_NXDOMAIN: u16 = 3;

/// 解析出来的一条 DNS 查询。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuery {
    pub id: u16,
    /// 原始 flags；响应里只保留 RD 位。
    pub flags: u16,
    /// 规范化后的 QNAME（小写、无尾点）。
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// 原始 question 段（QNAME + QTYPE + QCLASS），响应原样回填。
    question: Vec<u8>,
}

impl DnsQuery {
    /// 原始 question 段。
    pub fn question(&self) -> &[u8] {
        &self.question
    }

    /// 是否为 A 查询。
    pub fn is_a(&self) -> bool {
        self.qtype == TYPE_A
    }

    /// 是否为 AAAA 查询。
    pub fn is_aaaa(&self) -> bool {
        self.qtype == TYPE_AAAA
    }
}

/// 解析 DNS 查询报文。
pub fn parse_query(packet: &[u8]) -> Result<DnsQuery, StackError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(malformed(format!(
            "dns packet of {} bytes is shorter than the {DNS_HEADER_LEN}-byte header",
            packet.len()
        )));
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & FLAG_QR != 0 {
        return Err(malformed("dns packet has the QR bit set; expected a query"));
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return Err(malformed("dns query carries no question"));
    }

    let (name, next) = read_name(packet, DNS_HEADER_LEN)?;
    if next + 4 > packet.len() {
        return Err(malformed("dns question is truncated"));
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    let qclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);

    Ok(DnsQuery {
        id,
        flags,
        name,
        qtype,
        qclass,
        question: packet[DNS_HEADER_LEN..next + 4].to_vec(),
    })
}

/// 构造 A 记录响应（`NOERROR`，1 条答案）。
pub fn encode_a_response(query: &DnsQuery, ip: Ipv4Addr, ttl_secs: u8) -> Vec<u8> {
    let mut out = encode_header(query, 1, RCODE_NOERROR);
    push_answer_header(&mut out, TYPE_A, ttl_secs, 4);
    out.extend_from_slice(&ip.octets());
    out
}

/// 构造 AAAA 记录响应（`NOERROR`，1 条答案）。
pub fn encode_aaaa_response(query: &DnsQuery, ip: Ipv6Addr, ttl_secs: u8) -> Vec<u8> {
    let mut out = encode_header(query, 1, RCODE_NOERROR);
    push_answer_header(&mut out, TYPE_AAAA, ttl_secs, 16);
    out.extend_from_slice(&ip.octets());
    out
}

/// 构造无答案响应（`NOERROR` 空答案，或指定 rcode）。
///
/// AAAA 查询默认走这里：fake-ip 只有 IPv4 地址池，返回空答案能让客户端
/// 立刻回落到 A 查询，而不是等一个永远不来的 AAAA。
pub fn encode_empty_response(query: &DnsQuery, rcode: u16) -> Vec<u8> {
    encode_header(query, 0, rcode)
}

fn encode_header(query: &DnsQuery, answer_count: u16, rcode: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + query.question.len() + 16);
    out.extend_from_slice(&query.id.to_be_bytes());
    let flags = FLAG_QR | (query.flags & FLAG_RD) | FLAG_RA | (rcode & 0x000F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT：只支持单问题
    out.extend_from_slice(&answer_count.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&query.question);
    out
}

/// 答案公共头：名字用 0xC00C 指针指回问题区（唯一合法且最省字节的写法）。
fn push_answer_header(out: &mut Vec<u8>, rtype: u16, ttl_secs: u8, rdlength: u16) {
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&u32::from(ttl_secs).to_be_bytes());
    out.extend_from_slice(&rdlength.to_be_bytes());
}

/// 读取 QNAME，返回（规范化名字，问题段之后的下标）。
fn read_name(packet: &[u8], start: usize) -> Result<(String, usize), StackError> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut after: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;

    loop {
        if pos >= packet.len() {
            return Err(malformed("dns name runs past the end of the packet"));
        }
        let len = packet[pos];

        // 压缩指针：高两位 11，后 14 位是偏移。
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err(malformed("truncated dns compression pointer"));
            }
            let target = (((len & 0x3F) as usize) << 8) | packet[pos + 1] as usize;
            if after.is_none() {
                after = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 {
                return Err(malformed("dns compression pointer loop"));
            }
            if target >= pos {
                return Err(malformed("dns compression pointer must point backwards"));
            }
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 {
            return Err(malformed(format!("unsupported dns label type {len:#x}")));
        }
        if len == 0 {
            pos += 1;
            break;
        }

        let label_len = len as usize;
        if pos + 1 + label_len > packet.len() {
            return Err(malformed("truncated dns label"));
        }
        wire_len += label_len + 1;
        if wire_len > 255 {
            return Err(malformed("dns name exceeds 255 bytes"));
        }
        let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + label_len])
            .map_err(|_| malformed("dns label is not valid utf-8"))?;
        labels.push(label.to_ascii_lowercase());
        pos += 1 + label_len;
    }

    Ok((labels.join("."), after.unwrap_or(pos)))
}

fn malformed(reason: impl Into<String>) -> StackError {
    StackError::Malformed(reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query_bytes(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
        out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out
    }

    #[test]
    fn parses_a_query() {
        let packet = query_bytes("Example.COM", TYPE_A);
        let query = parse_query(&packet).unwrap();
        assert_eq!(query.id, 0x1234);
        assert_eq!(query.name, "example.com");
        assert_eq!(query.qtype, TYPE_A);
        assert_eq!(query.qclass, CLASS_IN);
        assert!(query.is_a());
        assert_eq!(query.question(), &packet[DNS_HEADER_LEN..]);
    }

    #[test]
    fn a_response_has_one_compressed_answer() {
        let query = parse_query(&query_bytes("fake.example", TYPE_A)).unwrap();
        let response = encode_a_response(&query, Ipv4Addr::new(198, 18, 0, 1), 3);

        assert_eq!(&response[0..2], &0x1234u16.to_be_bytes());
        let flags = u16::from_be_bytes([response[2], response[3]]);
        assert_eq!(flags & FLAG_QR, FLAG_QR);
        assert_eq!(flags & FLAG_RD, FLAG_RD, "RD 位要回显");
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([response[4], response[5]]), 1);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);

        let question_len = query.question().len();
        let answer = &response[DNS_HEADER_LEN + question_len..];
        assert_eq!(&answer[0..2], &[0xC0, 0x0C]);
        assert_eq!(u16::from_be_bytes([answer[2], answer[3]]), TYPE_A);
        assert_eq!(u16::from_be_bytes([answer[4], answer[5]]), CLASS_IN);
        assert_eq!(
            u32::from_be_bytes([answer[6], answer[7], answer[8], answer[9]]),
            3
        );
        assert_eq!(u16::from_be_bytes([answer[10], answer[11]]), 4);
        assert_eq!(&answer[12..16], &[198, 18, 0, 1]);
    }

    #[test]
    fn aaaa_response_carries_sixteen_bytes() {
        let query = parse_query(&query_bytes("v6.example", TYPE_AAAA)).unwrap();
        let ip = Ipv6Addr::LOCALHOST;
        let response = encode_aaaa_response(&query, ip, 1);
        let question_len = query.question().len();
        let answer = &response[DNS_HEADER_LEN + question_len..];
        assert_eq!(u16::from_be_bytes([answer[2], answer[3]]), TYPE_AAAA);
        assert_eq!(u16::from_be_bytes([answer[10], answer[11]]), 16);
        assert_eq!(&answer[12..28], &ip.octets());
    }

    #[test]
    fn empty_response_has_no_answers() {
        let query = parse_query(&query_bytes("v6.example", TYPE_AAAA)).unwrap();
        let response = encode_empty_response(&query, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(response.len(), DNS_HEADER_LEN + query.question().len());
    }

    #[test]
    fn compression_pointer_is_followed() {
        // 头部 12 字节；偏移 12 处开始放 "a.example"（11 字节，占 12..23）；
        // 偏移 23 处放 "b" + 指针(→12)。
        let mut packet = vec![0u8; DNS_HEADER_LEN];
        packet.extend_from_slice(&[1, b'a', 7]);
        packet.extend_from_slice(b"example");
        packet.push(0);
        assert_eq!(packet.len(), 23);

        packet.extend_from_slice(&[1, b'b', 0xC0, 12]);
        packet.extend_from_slice(&TYPE_A.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());

        let (name, next) = read_name(&packet, 23).unwrap();
        assert_eq!(name, "b.a.example");
        assert_eq!(next, 27, "指针之后的位置应跳过 b 标签与 2 字节指针");
    }

    #[test]
    fn response_packet_is_rejected_as_a_query() {
        let mut packet = query_bytes("example.com", TYPE_A);
        packet[2] |= 0x80; // QR
        assert!(parse_query(&packet).is_err());
    }

    #[test]
    fn truncated_and_zero_question_packets_are_rejected() {
        assert!(parse_query(&[0u8; 8]).is_err());
        let mut packet = query_bytes("example.com", TYPE_A);
        packet[4] = 0;
        packet[5] = 0;
        assert!(parse_query(&packet).is_err());
        assert!(parse_query(&query_bytes("example.com", TYPE_A)[..20]).is_err());
    }

    #[test]
    fn compression_loop_is_rejected() {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[0xC0, 12]); // 指针指向自身
        packet.extend_from_slice(&TYPE_A.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(parse_query(&packet).is_err());
    }

    #[test]
    fn qname_length_is_capped_at_255_bytes() {
        // 64 个 4 字节标签 = 256 字节线长，必须拒绝。
        let mut packet = Vec::new();
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&0x0100u16.to_be_bytes());
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&[0u8; 6]);
        for _ in 0..64 {
            packet.push(3);
            packet.extend_from_slice(b"abc");
        }
        packet.push(0);
        packet.extend_from_slice(&TYPE_A.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        assert!(parse_query(&packet).is_err());
    }
}
