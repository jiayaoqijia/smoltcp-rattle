// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Parses and emits packets with `smoltcp` 0.14.0, and writes each case with the crate's answer, for
//! tests/vector_test to replay. Two lines per case:
//!
//! ```text
//! p KIND FAMILY SRC DST HEX          parse the packet; FAMILY is 4, 6, 46 or 64, for the pseudo-header's addresses
//!   E | O FIELDS... OFFSET | X | P     refused, accepted, accepted but not supported here, or no result
//! e KIND FAMILY SRC DST FIELDS... HEX  emit into the buffer
//!   B HEX | P                          the buffer afterwards, or no result
//! ```
//!
//! An option that is absent is `-`, and a pair is `a:b`.

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::*;
use std::fmt::Write as _;
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};

struct Random(u64);

impl Random {
    // SplitMix64, by Sebastiano Vigna, in the public domain.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 * b.len() + 1);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    if b.is_empty() {
        s.push('.');
    }
    s
}

fn opt<T: std::fmt::Display>(o: Option<T>) -> String {
    match o {
        None => "-".into(),
        Some(v) => v.to_string(),
    }
}

fn pair(o: Option<(u32, u32)>) -> String {
    match o {
        None => "-".into(),
        Some((a, b)) => format!("{a}:{b}"),
    }
}

fn mac(a: EthernetAddress) -> u64 {
    a.0.iter().fold(0u64, |acc, &b| acc * 256 + b as u64)
}

fn to_mac(v: u64) -> EthernetAddress {
    let b = v.to_be_bytes();
    EthernetAddress([b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[derive(Clone, Copy)]
struct Addrs {
    family: u32,
    src: u128,
    dst: u128,
}

impl Addrs {
    fn random(r: &mut Random) -> Addrs {
        let family = match r.below(20) {
            0 => 46,
            1 => 64,
            k if k < 11 => 4,
            _ => 6,
        };
        let (src, dst) = if family == 4 || family == 46 {
            (r.next() as u32 as u128, r.next() as u32 as u128)
        } else {
            ((r.next() as u128) << 64 | r.next() as u128, (r.next() as u128) << 64 | r.next() as u128)
        };
        let (src, dst) = match family {
            46 => (src, (r.next() as u128) << 64 | r.next() as u128),
            64 => (src, r.next() as u32 as u128),
            _ => (src, dst),
        };
        Addrs { family, src, dst }
    }
    fn ip(&self) -> (IpAddress, IpAddress) {
        let v4 = |x: u128| IpAddress::Ipv4(Ipv4Address::from(x as u32));
        let v6 = |x: u128| IpAddress::Ipv6(Ipv6Address::from(x));
        match self.family {
            4 => (v4(self.src), v4(self.dst)),
            6 => (v6(self.src), v6(self.dst)),
            46 => (v4(self.src), v6(self.dst)),
            _ => (v6(self.src), v4(self.dst)),
        }
    }
    fn text(&self) -> String {
        format!("{} {} {}", self.family, self.src, self.dst)
    }
}

struct Out {
    file: std::io::BufWriter<std::fs::File>,
    cases: [u64; 4],
}

impl Out {
    fn case(&mut self, line: String, answer: String) {
        let k = match answer.as_bytes()[0] {
            b'O' | b'B' => 0,
            b'E' => 1,
            b'X' => 2,
            _ => 3,
        };
        self.cases[k] += 1;
        writeln!(self.file, "{line}\n{answer}").unwrap();
    }
}

fn caught<T>(f: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(f)).ok()
}

// ---- Parsing

fn parse(kind: &str, a: Addrs, b: &[u8]) -> String {
    let caps = ChecksumCapabilities::default();
    let (src, dst) = a.ip();
    let r = caught(|| -> smoltcp::wire::Result<String> {
        Ok(match kind {
            "eth" => {
                let f = EthernetFrame::new_checked(b)?;
                let r = EthernetRepr::parse(&f)?;
                format!("O {} {} {} 14", mac(r.src_addr), mac(r.dst_addr), u16::from(r.ethertype))
            }
            "arp" => {
                let p = ArpPacket::new_checked(b)?;
                let ArpRepr::EthernetIpv4 {
                    operation,
                    source_hardware_addr,
                    source_protocol_addr,
                    target_hardware_addr,
                    target_protocol_addr,
                } = ArpRepr::parse(&p)?
                else {
                    return Ok("X".into());
                };
                format!(
                    "O {} {} {} {} {} 0",
                    u16::from(operation),
                    mac(source_hardware_addr),
                    u32::from(source_protocol_addr),
                    mac(target_hardware_addr),
                    u32::from(target_protocol_addr)
                )
            }
            "ipv4" => {
                let p = Ipv4Packet::new_checked(b)?;
                let r = Ipv4Repr::parse(&p, &caps)?;
                format!(
                    "O {} {} {} {} {} {}",
                    u32::from(r.src_addr),
                    u32::from(r.dst_addr),
                    u8::from(r.next_header),
                    r.payload_len,
                    r.hop_limit,
                    p.header_len()
                )
            }
            "ipv6" => {
                let p = Ipv6Packet::new_checked(b)?;
                let r = Ipv6Repr::parse(&p)?;
                format!(
                    "O {} {} {} {} {} 40",
                    u128::from(r.src_addr),
                    u128::from(r.dst_addr),
                    u8::from(r.next_header),
                    r.payload_len,
                    r.hop_limit
                )
            }
            "udp" => {
                let p = UdpPacket::new_checked(b)?;
                let r = UdpRepr::parse(&p, &src, &dst, &caps)?;
                format!("O {} {} 8", r.src_port, r.dst_port)
            }
            "icmp" => {
                let p = Icmpv4Packet::new_checked(b)?;
                match Icmpv4Repr::parse(&p, &caps)? {
                    Icmpv4Repr::EchoRequest { ident, seq_no, .. } => format!("O 1 {ident} {seq_no} 8"),
                    Icmpv4Repr::EchoReply { ident, seq_no, .. } => format!("O 0 {ident} {seq_no} 8"),
                    _ => "X".into(),
                }
            }
            _ => {
                let p = TcpPacket::new_checked(b)?;
                let r = TcpRepr::parse(&p, &src, &dst, &caps)?;
                let control = match r.control {
                    TcpControl::None => 0,
                    TcpControl::Psh => 1,
                    TcpControl::Syn => 2,
                    TcpControl::Fin => 3,
                    TcpControl::Rst => 4,
                };
                format!(
                    "O {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                    r.src_port,
                    r.dst_port,
                    control,
                    r.seq_number.0 as u32,
                    opt(r.ack_number.map(|s| s.0 as u32)),
                    r.window_len,
                    opt(r.window_scale),
                    opt(r.max_seg_size),
                    r.sack_permitted as u8,
                    pair(r.sack_ranges[0]),
                    pair(r.sack_ranges[1]),
                    pair(r.sack_ranges[2]),
                    pair(r.timestamp.map(|t| (t.tsval, t.tsecr))),
                    p.header_len()
                )
            }
        })
    });
    match r {
        None => "P".into(),
        Some(Err(_)) => "E".into(),
        Some(Ok(s)) => s,
    }
}

// ---- Packets to start from, which the crate's emitters write

fn tcp_repr<'a>(r: &mut Random, payload: &'a [u8]) -> TcpRepr<'a> {
    let some = |r: &mut Random, p: u64| r.chance(p);
    let block = |r: &mut Random| if r.chance(60) { Some((r.next() as u32, r.next() as u32)) } else { None };
    TcpRepr {
        src_port: if r.chance(2) { 0 } else { r.next() as u16 },
        dst_port: if r.chance(2) { 0 } else { r.next() as u16 },
        control: [TcpControl::None, TcpControl::Psh, TcpControl::Syn, TcpControl::Fin, TcpControl::Rst]
            [r.below(5) as usize],
        seq_number: TcpSeqNumber(r.next() as i32),
        ack_number: if some(r, 70) { Some(TcpSeqNumber(r.next() as i32)) } else { None },
        window_len: r.next() as u16,
        window_scale: if some(r, 30) { Some(r.below(20) as u8) } else { None },
        max_seg_size: if some(r, 30) { Some(r.next() as u16) } else { None },
        sack_permitted: some(r, 25),
        sack_ranges: if some(r, 40) { [block(r), block(r), block(r)] } else { [None, None, None] },
        timestamp: if some(r, 40) { Some(TcpTimestampRepr::new(r.next() as u32, r.next() as u32)) } else { None },
        payload,
    }
}

fn start(kind: &str, r: &mut Random, a: Addrs) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let (src, dst) = a.ip();
    let plen = r.below(40) as usize;
    let payload = r.bytes(plen);
    match kind {
        "eth" => {
            let mut b = vec![0u8; 14 + payload.len()];
            b[14..].copy_from_slice(&payload);
            let e = EthernetRepr {
                src_addr: to_mac(r.next() >> 16),
                dst_addr: to_mac(r.next() >> 16),
                ethertype: EthernetProtocol::from(r.next() as u16),
            };
            e.emit(&mut EthernetFrame::new_unchecked(&mut b[..]));
            b
        }
        "arp" => {
            let mut b = vec![0u8; 28];
            ArpRepr::EthernetIpv4 {
                operation: ArpOperation::from(if r.chance(80) { 1 + r.below(2) as u16 } else { r.next() as u16 }),
                source_hardware_addr: to_mac(r.next() >> 16),
                source_protocol_addr: Ipv4Address::from(r.next() as u32),
                target_hardware_addr: to_mac(r.next() >> 16),
                target_protocol_addr: Ipv4Address::from(r.next() as u32),
            }
            .emit(&mut ArpPacket::new_unchecked(&mut b[..]));
            b
        }
        "ipv4" => {
            let mut b = vec![0u8; 20 + payload.len()];
            b[20..].copy_from_slice(&payload);
            Ipv4Repr {
                src_addr: Ipv4Address::from(r.next() as u32),
                dst_addr: Ipv4Address::from(r.next() as u32),
                next_header: IpProtocol::from(r.next() as u8),
                payload_len: payload.len(),
                hop_limit: r.next() as u8,
            }
            .emit(&mut Ipv4Packet::new_unchecked(&mut b[..]), &caps);
            b
        }
        "ipv6" => {
            let mut b = vec![0u8; 40 + payload.len()];
            b[40..].copy_from_slice(&payload);
            Ipv6Repr {
                src_addr: Ipv6Address::from((r.next() as u128) << 64 | r.next() as u128),
                dst_addr: Ipv6Address::from((r.next() as u128) << 64 | r.next() as u128),
                next_header: IpProtocol::from(r.next() as u8),
                payload_len: payload.len(),
                hop_limit: r.next() as u8,
            }
            .emit(&mut Ipv6Packet::new_unchecked(&mut b[..]));
            b
        }
        "udp" => {
            let mut b = vec![0u8; 8 + payload.len()];
            let u = UdpRepr { src_port: r.next() as u16, dst_port: if r.chance(3) { 0 } else { r.next() as u16 } };
            let n = payload.len();
            let ok = caught(|| {
                u.emit(&mut UdpPacket::new_unchecked(&mut b[..]), &src, &dst, n, |p| p.copy_from_slice(&payload), &caps)
            });
            if ok.is_none() {
                b[8..].copy_from_slice(&payload);
            }
            b
        }
        "icmp" => {
            let mut b = vec![0u8; 8 + payload.len()];
            let (ident, seq_no) = (r.next() as u16, r.next() as u16);
            let e = if r.chance(50) {
                Icmpv4Repr::EchoRequest { ident, seq_no, data: &payload }
            } else {
                Icmpv4Repr::EchoReply { ident, seq_no, data: &payload }
            };
            e.emit(&mut Icmpv4Packet::new_unchecked(&mut b[..]), &caps);
            if r.chance(10) {
                b[0] = [3u8, 11, 5, 13, 99][r.below(5) as usize];
            }
            b
        }
        _ => {
            let t = tcp_repr(r, &payload);
            let mut b = vec![0u8; t.buffer_len()];
            let ok = caught(|| t.emit(&mut TcpPacket::new_unchecked(&mut b[..]), &src, &dst, &caps));
            if ok.is_none() || r.chance(25) {
                // Options of every kind, some of them wrong, in a header of up to 60 bytes
                b = vec![0u8; 60 + payload.len()];
                let head = r.bytes(20);
                b[..20].copy_from_slice(&head);
                let mut i = 20;
                let end = 20 + 4 * r.below(11) as usize;
                while i < end {
                    let k = [0u8, 1, 2, 3, 4, 5, 8, 8, 5, 2, 30][r.below(11) as usize];
                    let l = match (k, r.chance(85)) {
                        (0 | 1, _) => 1,
                        (2, true) => 4,
                        (3, true) => 3,
                        (4, true) => 2,
                        (5, true) => 2 + 8 * (1 + r.below(4) as usize),
                        (8, true) => 10,
                        _ => r.below(12) as usize,
                    };
                    b[i] = k;
                    if i + 1 < end && l > 1 {
                        b[i + 1] = l as u8;
                    }
                    for j in i + 2..(i + l).min(end) {
                        b[j] = r.next() as u8;
                    }
                    i += l.max(1);
                }
                b[12] = ((end / 4) as u8) << 4 | (b[12] & 0x0f);
                b[13] = [0u8, 0x10, 0x02, 0x12, 0x11, 0x14, 0x18, 0x08, 0x03, 0x06][r.below(10) as usize];
                b.truncate(end);
                b.extend_from_slice(&payload);
                if b[0] == 0 && b[1] == 0 {
                    b[1] = 1;
                }
                if a.family == 4 || a.family == 6 {
                    TcpPacket::new_unchecked(&mut b[..]).fill_checksum(&src, &dst);
                }
            }
            b
        }
    }
}

fn mutate(kind: &str, r: &mut Random, a: Addrs, mut b: Vec<u8>) -> Vec<u8> {
    let (src, dst) = a.ip();
    for _ in 0..r.below(3) {
        match r.below(6) {
            0 if !b.is_empty() => {
                let i = r.below(b.len() as u64) as usize;
                b[i] = r.next() as u8;
            }
            1 => b.truncate(r.below(b.len() as u64 + 1) as usize),
            2 => b.push(r.next() as u8),
            3 if b.len() > 4 => {
                let i = [0usize, 2, 4, 12, 13][r.below(5) as usize].min(b.len() - 1);
                b[i] = r.next() as u8;
            }
            _ => {}
        }
    }
    // Make the checksum right again, so that the checks after it are reached
    if r.chance(60) && a.family != 46 && a.family != 64 {
        let _ = caught(|| match kind {
            "ipv4" if b.len() >= 20 && (b[0] & 15) as usize * 4 <= b.len() => {
                Ipv4Packet::new_unchecked(&mut b[..]).fill_checksum()
            }
            "udp" if b.len() >= 8 => UdpPacket::new_unchecked(&mut b[..]).fill_checksum(&src, &dst),
            "icmp" if b.len() >= 8 => Icmpv4Packet::new_unchecked(&mut b[..]).fill_checksum(),
            "tcp" if b.len() >= 20 => TcpPacket::new_unchecked(&mut b[..]).fill_checksum(&src, &dst),
            _ => {}
        });
    }
    b
}

// ---- Emitting

fn emit(kind: &str, r: &mut Random, a: Addrs) -> (String, String) {
    let caps = ChecksumCapabilities::default();
    let (src, dst) = a.ip();
    let plen = r.below(40) as usize;
    let payload = r.bytes(plen);
    let short = r.chance(5);
    let mut fields = String::new();
    let (mut b, done): (Vec<u8>, Option<()>) = match kind {
        "eth" => {
            let e = EthernetRepr {
                src_addr: to_mac(r.next() >> 16),
                dst_addr: to_mac(r.next() >> 16),
                ethertype: EthernetProtocol::from(r.next() as u16),
            };
            write!(fields, "{} {} {}", mac(e.src_addr), mac(e.dst_addr), u16::from(e.ethertype)).unwrap();
            let len = if short { r.below(14) as usize } else { 14 + payload.len() };
            let mut b = r.bytes(len);
            let done = caught(|| e.emit(&mut EthernetFrame::new_unchecked(&mut b[..])));
            (b, done)
        }
        "arp" => {
            let (op, sha, spa, tha, tpa) =
                (r.next() as u16, r.next() >> 16, r.next() as u32, r.next() >> 16, r.next() as u32);
            write!(fields, "{op} {sha} {spa} {tha} {tpa}").unwrap();
            let e = ArpRepr::EthernetIpv4 {
                operation: ArpOperation::from(op),
                source_hardware_addr: to_mac(sha),
                source_protocol_addr: Ipv4Address::from(spa),
                target_hardware_addr: to_mac(tha),
                target_protocol_addr: Ipv4Address::from(tpa),
            };
            let len = if short { r.below(28) as usize } else { 28 + r.below(4) as usize };
            let mut b = r.bytes(len);
            let done = caught(|| e.emit(&mut ArpPacket::new_unchecked(&mut b[..])));
            (b, done)
        }
        "ipv4" => {
            let e = Ipv4Repr {
                src_addr: Ipv4Address::from(r.next() as u32),
                dst_addr: Ipv4Address::from(r.next() as u32),
                next_header: IpProtocol::from(r.next() as u8),
                payload_len: if r.chance(5) { r.below(65516) as usize } else { payload.len() },
                hop_limit: r.next() as u8,
            };
            write!(
                fields,
                "{} {} {} {} {}",
                u32::from(e.src_addr),
                u32::from(e.dst_addr),
                u8::from(e.next_header),
                e.payload_len,
                e.hop_limit
            )
            .unwrap();
            let len = if short { r.below(20) as usize } else { 20 + payload.len() };
            let mut b = r.bytes(len);
            let done = caught(|| e.emit(&mut Ipv4Packet::new_unchecked(&mut b[..]), &caps));
            (b, done)
        }
        "ipv6" => {
            let e = Ipv6Repr {
                src_addr: Ipv6Address::from((r.next() as u128) << 64 | r.next() as u128),
                dst_addr: Ipv6Address::from((r.next() as u128) << 64 | r.next() as u128),
                next_header: IpProtocol::from(r.next() as u8),
                payload_len: if r.chance(5) { r.below(65536) as usize } else { payload.len() },
                hop_limit: r.next() as u8,
            };
            write!(
                fields,
                "{} {} {} {} {}",
                u128::from(e.src_addr),
                u128::from(e.dst_addr),
                u8::from(e.next_header),
                e.payload_len,
                e.hop_limit
            )
            .unwrap();
            let len = if short { r.below(40) as usize } else { 40 + payload.len() };
            let mut b = r.bytes(len);
            let done = caught(|| e.emit(&mut Ipv6Packet::new_unchecked(&mut b[..])));
            (b, done)
        }
        "udp" => {
            let e = UdpRepr { src_port: r.next() as u16, dst_port: r.next() as u16 };
            let n = payload.len();
            write!(fields, "{} {} {}", e.src_port, e.dst_port, n).unwrap();
            let len = if short { r.below(8 + n as u64) as usize } else { 8 + n };
            let mut b = r.bytes(len);
            if !short {
                b[8..].copy_from_slice(&payload);
            }
            let done = caught(|| {
                e.emit(&mut UdpPacket::new_unchecked(&mut b[..]), &src, &dst, n, |_| {}, &caps)
            });
            (b, done)
        }
        "icmp" => {
            let (ident, seq_no, request) = (r.next() as u16, r.next() as u16, r.chance(50));
            write!(fields, "{} {ident} {seq_no}", request as u8).unwrap();
            let len = if short { r.below(8) as usize } else { 8 + payload.len() };
            let mut b = r.bytes(len);
            let data = b.get(8..).map(|d| d.to_vec()).unwrap_or_default();
            let e = if request {
                Icmpv4Repr::EchoRequest { ident, seq_no, data: &data }
            } else {
                Icmpv4Repr::EchoReply { ident, seq_no, data: &data }
            };
            let done = caught(|| e.emit(&mut Icmpv4Packet::new_unchecked(&mut b[..]), &caps));
            (b, done)
        }
        _ => {
            let t = tcp_repr(r, &payload);
            let control = match t.control {
                TcpControl::None => 0,
                TcpControl::Psh => 1,
                TcpControl::Syn => 2,
                TcpControl::Fin => 3,
                TcpControl::Rst => 4,
            };
            write!(
                fields,
                "{} {} {} {} {} {} {} {} {} {} {} {} {}",
                t.src_port,
                t.dst_port,
                control,
                t.seq_number.0 as u32,
                opt(t.ack_number.map(|s| s.0 as u32)),
                t.window_len,
                opt(t.window_scale),
                opt(t.max_seg_size),
                t.sack_permitted as u8,
                pair(t.sack_ranges[0]),
                pair(t.sack_ranges[1]),
                pair(t.sack_ranges[2]),
                pair(t.timestamp.map(|x| (x.tsval, x.tsecr)))
            )
            .unwrap();
            let hl = t.header_len();
            let len = if short { r.below(hl as u64) as usize } else { hl + payload.len() };
            let mut b = r.bytes(len);
            if !short {
                b[hl..].copy_from_slice(&payload);
            }
            let done = caught(|| t.emit(&mut TcpPacket::new_unchecked(&mut b[..]), &src, &dst, &caps));
            (b, done)
        }
    };
    let line = format!("e {kind} {} {fields} {}", a.text(), hex(&b));
    let answer = match done {
        None => "P".into(),
        Some(()) => format!("B {}", hex(&b)),
    };
    b.clear();
    (line, answer)
}

fn main() {
    let path = std::env::args().nth(1).expect("the file to write");
    let mut out = Out { file: std::io::BufWriter::new(std::fs::File::create(path).unwrap()), cases: [0; 4] };
    std::panic::set_hook(Box::new(|_| {}));
    let mut r = Random(0x5eed_0002);
    let kinds = ["eth", "arp", "ipv4", "ipv6", "udp", "icmp", "tcp"];
    let per = 40000;
    for kind in kinds {
        for _ in 0..per {
            let a = Addrs::random(&mut r);
            if r.chance(70) {
                let b = start(kind, &mut r, a);
                let b = if r.chance(50) { mutate(kind, &mut r, a, b) } else { b };
                let answer = parse(kind, a, &b);
                out.case(format!("p {kind} {} {}", a.text(), hex(&b)), answer);
            } else {
                let (line, answer) = emit(kind, &mut r, a);
                out.case(line, answer);
            }
        }
    }
    out.file.flush().unwrap();
    let c = out.cases;
    eprintln!(
        "{} cases: {} accepted or written, {} refused, {} not supported here",
        c.iter().sum::<u64>(),
        c[0],
        c[1] + c[3],
        c[2]
    );
}
