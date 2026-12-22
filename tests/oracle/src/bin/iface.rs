// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Writes cases for tests/iface_test with the crate's own `Interface`: random scripts of frames that a peer, a gateway
// and strangers send, damaged, repeated and out of order, and of calls that a program makes on its sockets, with the
// frames the interface sends and the answers it gives. `cargo run --release --bin iface -- N > cases` writes N cases.
//
// A case starts with `case N MEDIUM MTU SEED GATEWAY SECOND`, then `sockets` with the order in which the sockets were
// added and their buffer sizes. Each step is one line `> OP ...`, then `= ANSWER`, then the status line `s ...`.
// `inject HEX` gives the device a frame, and `poll T FULL` polls at T microseconds, the device refusing to transmit
// if FULL is 1; its answer is the frames the interface sent, in hex, or `.`.

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::{icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress,
    IpCidr, IpEndpoint, IpListenEndpoint, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
    TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use smoltcp::phy::ChecksumCapabilities;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::Write as _;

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
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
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

fn pattern(start: u64, len: usize) -> Vec<u8> {
    (0..len as u64).map(|i| ((start + i) * 7 % 251) as u8).collect()
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0; len];
        let r = f(&mut b);
        self.0.push(b);
        r
    }
}

struct Dev {
    medium: Medium,
    mtu: usize,
    full: bool,
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

impl phy::Device for Dev {
    type RxToken<'a> = Rx where Self: 'a;
    type TxToken<'a> = Tx<'a> where Self: 'a;
    fn receive(&mut self, _t: Instant) -> Option<(Rx, Tx<'_>)> {
        let p = self.rx.pop_front()?;
        Some((Rx(p), Tx(&mut self.tx)))
    }
    fn transmit(&mut self, _t: Instant) -> Option<Tx<'_>> {
        if self.full { None } else { Some(Tx(&mut self.tx)) }
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = self.medium;
        c.max_transmission_unit = self.mtu;
        c
    }
}

const ME: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const PEER: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const SILENT: Ipv4Address = Ipv4Address::new(10, 0, 0, 3);
const GW: Ipv4Address = Ipv4Address::new(10, 0, 0, 254);
const FAR: Ipv4Address = Ipv4Address::new(192, 168, 5, 5);
const NET_BROADCAST: Ipv4Address = Ipv4Address::new(10, 0, 0, 255);
const SECOND: Ipv4Address = Ipv4Address::new(172, 16, 0, 1);
const MAC_ME: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 1]);
const MAC_PEER: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 2]);
const MAC_GW: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 0xfe]);
const MAC_OTHER: EthernetAddress = EthernetAddress([2, 0, 0, 0, 0, 9]);

fn state_name(s: tcp::State) -> &'static str {
    match s {
        tcp::State::Closed => "closed",
        tcp::State::Listen => "listen",
        tcp::State::SynSent => "syn-sent",
        tcp::State::SynReceived => "syn-received",
        tcp::State::Established => "established",
        tcp::State::FinWait1 => "fin-wait-1",
        tcp::State::FinWait2 => "fin-wait-2",
        tcp::State::CloseWait => "close-wait",
        tcp::State::Closing => "closing",
        tcp::State::LastAck => "last-ack",
        tcp::State::TimeWait => "time-wait",
    }
}

fn ip_packet(src: Ipv4Address, dst: Ipv4Address, proto: IpProtocol, payload: &[u8]) -> Vec<u8> {
    let repr = Ipv4Repr { src_addr: src, dst_addr: dst, next_header: proto, payload_len: payload.len(), hop_limit: 64 };
    let mut b = vec![0u8; 20 + payload.len()];
    repr.emit(&mut Ipv4Packet::new_unchecked(&mut b[..]), &ChecksumCapabilities::default());
    b[20..].copy_from_slice(payload);
    b
}

fn udp_packet(src: Ipv4Address, dst: Ipv4Address, sport: u16, dport: u16, data: &[u8]) -> Vec<u8> {
    let repr = UdpRepr { src_port: sport, dst_port: dport };
    let mut d = vec![0u8; 8 + data.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut d[..]),
        &src.into(),
        &dst.into(),
        data.len(),
        |p| p.copy_from_slice(data),
        &ChecksumCapabilities::default(),
    );
    ip_packet(src, dst, IpProtocol::Udp, &d)
}

fn icmp_echo(src: Ipv4Address, dst: Ipv4Address, request: bool, ident: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut m = vec![0u8; 8 + data.len()];
    m[0] = if request { 8 } else { 0 };
    m[4..6].copy_from_slice(&ident.to_be_bytes());
    m[6..8].copy_from_slice(&seq.to_be_bytes());
    m[8..].copy_from_slice(data);
    let c = !checksum(&m);
    m[2..4].copy_from_slice(&c.to_be_bytes());
    ip_packet(src, dst, IpProtocol::Icmp, &m)
}

fn checksum(b: &[u8]) -> u16 {
    let mut s: u32 = 0;
    let mut i = 0;
    while i + 1 < b.len() {
        s += u16::from_be_bytes([b[i], b[i + 1]]) as u32;
        i += 2;
    }
    if i < b.len() {
        s += (b[i] as u32) << 8;
    }
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

#[allow(clippy::too_many_arguments)]
fn tcp_packet(src: Ipv4Address, dst: Ipv4Address, sport: u16, dport: u16, control: TcpControl, seq: u32,
              ack: Option<u32>, window: u16, mss: Option<u16>, data: &[u8]) -> Vec<u8> {
    let repr = TcpRepr {
        src_port: sport,
        dst_port: dport,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: window,
        window_scale: None,
        max_seg_size: mss,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: data,
    };
    let mut t = vec![0u8; repr.buffer_len()];
    repr.emit(&mut TcpPacket::new_unchecked(&mut t[..]), &src.into(), &dst.into(), &ChecksumCapabilities::default());
    ip_packet(src, dst, IpProtocol::Tcp, &t)
}

fn arp(op: ArpOperation, sha: EthernetAddress, spa: Ipv4Address, tha: EthernetAddress, tpa: Ipv4Address) -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation: op,
        source_hardware_addr: sha,
        source_protocol_addr: spa,
        target_hardware_addr: tha,
        target_protocol_addr: tpa,
    };
    let mut b = vec![0u8; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut b[..]));
    b
}

fn ethernet(dst: EthernetAddress, src: EthernetAddress, ethertype: EthernetProtocol, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 14 + payload.len()];
    let mut f = EthernetFrame::new_unchecked(&mut b[..]);
    f.set_dst_addr(dst);
    f.set_src_addr(src);
    f.set_ethertype(ethertype);
    b[14..].copy_from_slice(payload);
    b
}

// One TCP connection as the peer sees it.
#[derive(Clone, Copy)]
struct Flow {
    my_port: u16,
    peer: Ipv4Address,
    peer_port: u16,
    next: u32,
    // What the peer has seen of the interface's side: the next sequence number, once it is known.
    theirs: Option<u32>,
    sent: u64,
}

struct Run {
    out: Vec<u8>,
    iface: Interface,
    dev: Dev,
    sockets: SocketSet<'static>,
    tcp: [SocketHandle; 2],
    udp: [SocketHandle; 2],
    icmp: SocketHandle,
    flows: Vec<Flow>,
    asked: Vec<Ipv4Address>,
    sent_app: [u64; 2],
}

impl Run {
    fn step(&mut self, op: &str, answer: &str) {
        let a = self.sockets.get::<tcp::Socket>(self.tcp[0]);
        let b = self.sockets.get::<tcp::Socket>(self.tcp[1]);
        let u0 = self.sockets.get::<udp::Socket>(self.udp[0]);
        let u1 = self.sockets.get::<udp::Socket>(self.udp[1]);
        let i = self.sockets.get::<icmp::Socket>(self.icmp);
        writeln!(self.out, "> {op}").unwrap();
        writeln!(self.out, "= {answer}").unwrap();
        writeln!(
            self.out,
            "s {} {} {} {} {} {} {} {} {} {} {}",
            state_name(a.state()),
            state_name(b.state()),
            a.recv_queue(),
            a.send_queue(),
            b.recv_queue(),
            b.send_queue(),
            u0.recv_queue(),
            u0.send_queue(),
            u1.recv_queue(),
            u1.send_queue(),
            i.recv_queue() + 100000 * i.send_queue()
        )
        .unwrap();
    }

    fn wrap(&self, dst: EthernetAddress, src: EthernetAddress, ethertype: EthernetProtocol, p: &[u8]) -> Vec<u8> {
        match self.dev.medium {
            Medium::Ethernet => ethernet(dst, src, ethertype, p),
            _ => p.to_vec(),
        }
    }

    fn inject(&mut self, frame: Vec<u8>) {
        let h = hex(&frame);
        self.dev.rx.push_back(frame);
        self.step(&format!("inject {h}"), ".");
    }

    // Reads the frames that the interface sent, as the peer would, to learn its sequence numbers and ARP requests.
    fn learn(&mut self, frames: &[Vec<u8>]) {
        for f in frames {
            let (ip, ethertype) = match self.dev.medium {
                Medium::Ethernet => {
                    if f.len() < 14 {
                        continue;
                    }
                    (&f[14..], u16::from_be_bytes([f[12], f[13]]))
                }
                _ => (&f[..], 0x0800),
            };
            if ethertype == 0x0806 {
                if ip.len() >= 28 && ip[7] == 1 {
                    self.asked.push(Ipv4Address::new(ip[24], ip[25], ip[26], ip[27]));
                }
                continue;
            }
            let Ok(p) = Ipv4Packet::new_checked(ip) else { continue };
            if p.next_header() != IpProtocol::Tcp {
                continue;
            }
            let Ok(t) = TcpPacket::new_checked(p.payload()) else { continue };
            for flow in self.flows.iter_mut() {
                if t.src_port() == flow.my_port && t.dst_port() == flow.peer_port && p.dst_addr() == flow.peer {
                    let len = t.payload().len() as u32 + t.syn() as u32 + t.fin() as u32;
                    let end = (t.seq_number().0 as u32).wrapping_add(len);
                    flow.theirs = Some(match flow.theirs {
                        Some(x) if (end.wrapping_sub(x) as i32) < 0 => x,
                        _ => end,
                    });
                }
            }
        }
    }

    fn poll(&mut self, t: u64, full: bool) {
        self.dev.full = full;
        self.iface.poll(Instant::from_micros(t as i64), &mut self.dev, &mut self.sockets);
        let frames = std::mem::take(&mut self.dev.tx);
        self.learn(&frames);
        let answer = if frames.is_empty() {
            ".".to_string()
        } else {
            frames.iter().map(|f| hex(f)).collect::<Vec<_>>().join(" ")
        };
        self.step(&format!("poll {t} {}", full as u8), &answer);
    }
}

fn mac_of(a: Ipv4Address) -> EthernetAddress {
    if a == GW { MAC_GW } else { MAC_PEER }
}

fn case(n: u64, out: &mut Vec<u8>) {
    let mut r = Random(n.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1face);
    let ethernet_medium = r.chance(80);
    let small = r.chance(20);
    let medium = if ethernet_medium { Medium::Ethernet } else { Medium::Ip };
    let mtu = match (ethernet_medium, small) {
        (true, false) => 1514,
        (true, true) => 590,
        (false, false) => 1500,
        (false, true) => 576,
    };
    let seed = r.next();
    let gateway = r.chance(70);
    let second = r.chance(20);
    let dev = Dev { medium, mtu, full: false, rx: VecDeque::new(), tx: Vec::new() };
    let mut config = Config::new(if ethernet_medium { HardwareAddress::Ethernet(MAC_ME) } else { HardwareAddress::Ip });
    config.random_seed = seed;
    let mut dev = dev;
    let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(ME), 24)).unwrap();
        if second {
            a.push(IpCidr::new(IpAddress::Ipv4(SECOND), 12)).unwrap();
        }
    });
    if gateway {
        iface.routes_mut().add_default_ipv4_route(GW).unwrap();
    }
    writeln!(out, "case {n} {} {mtu} {seed} {} {}", if ethernet_medium { "ethernet" } else { "ip" }, gateway as u8, second as u8).unwrap();

    let tcp_sizes = [r.pick(&[64usize, 1024, 4096]), r.pick(&[64usize, 1024, 4096]), r.pick(&[64usize, 1024, 4096]), r.pick(&[64usize, 1024, 4096])];
    let pk = [r.pick(&[1usize, 2, 4]), r.pick(&[1usize, 2, 4]), r.pick(&[1usize, 2, 4])];
    let pb = [r.pick(&[64usize, 300, 2048]), r.pick(&[64usize, 300, 2048]), r.pick(&[64usize, 300, 2048])];
    let mut order: Vec<u8> = vec![0, 1, 2, 3, 4];
    for i in (1..order.len()).rev() {
        let j = r.below(i as u64 + 1) as usize;
        order.swap(i, j);
    }
    writeln!(
        out,
        "sockets {} {} {} {} {} {} {} {} {} {} {}",
        order.iter().map(|x| x.to_string()).collect::<String>(),
        tcp_sizes[0], tcp_sizes[1], tcp_sizes[2], tcp_sizes[3], pk[0], pb[0], pk[1], pb[1], pk[2], pb[2]
    )
    .unwrap();
    let mut sockets = SocketSet::new(vec![]);
    let mut th = [None, None];
    let mut uh = [None, None];
    let mut ih = None;
    for &k in &order {
        match k {
            0 | 1 => {
                let i = k as usize;
                let mut s = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; tcp_sizes[2 * i]]),
                    tcp::SocketBuffer::new(vec![0; tcp_sizes[2 * i + 1]]),
                );
                if i == 0 {
                    s.listen(80).unwrap();
                }
                th[i] = Some(sockets.add(s));
            }
            2 | 3 => {
                let i = (k - 2) as usize;
                let mut s = udp::Socket::new(
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; pk[i]], vec![0; pb[i]]),
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; pk[i]], vec![0; pb[i]]),
                );
                if i == 0 {
                    s.bind(IpListenEndpoint { addr: None, port: 53 }).unwrap();
                } else {
                    s.bind((IpAddress::Ipv4(ME), 5000)).unwrap();
                }
                uh[i] = Some(sockets.add(s));
            }
            _ => {
                let mut s = icmp::Socket::new(
                    icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; pk[2]], vec![0; pb[2]]),
                    icmp::PacketBuffer::new(vec![icmp::PacketMetadata::EMPTY; pk[2]], vec![0; pb[2]]),
                );
                s.bind(icmp::Endpoint::Ident(0x77)).unwrap();
                ih = Some(sockets.add(s));
            }
        }
    }
    let mut run = Run {
        out: std::mem::take(out),
        iface,
        dev,
        sockets,
        tcp: [th[0].unwrap(), th[1].unwrap()],
        udp: [uh[0].unwrap(), uh[1].unwrap()],
        icmp: ih.unwrap(),
        flows: Vec::new(),
        asked: Vec::new(),
        sent_app: [0, 0],
    };
    let mut past: Vec<Vec<u8>> = Vec::new();
    let mut held: Vec<Vec<u8>> = Vec::new();
    let mut t: u64 = 0;
    let steps = 10 + r.below(60);
    for _ in 0..steps {
        let k = r.below(100);
        let mut frame: Option<Vec<u8>> = None;
        if k < 8 {
            // ARP: a request for one of our addresses or not, or a reply, perhaps strange.
            let from = r.pick(&[PEER, GW, PEER, Ipv4Address::new(8, 8, 8, 8), Ipv4Address::new(0, 0, 0, 0)]);
            let sha = if r.chance(90) { mac_of(from) } else { EthernetAddress([1, 0, 0x5e, 0, 0, 1]) };
            let op = r.pick(&[ArpOperation::Request, ArpOperation::Reply, ArpOperation::Reply, ArpOperation::Unknown(3)]);
            let target = r.pick(&[ME, ME, ME, SILENT, SECOND]);
            let tha = if op == ArpOperation::Request { EthernetAddress([0; 6]) } else { MAC_ME };
            let dst = if op == ArpOperation::Request && r.chance(70) { EthernetAddress::BROADCAST } else { MAC_ME };
            frame = Some(run.wrap(dst, sha, EthernetProtocol::Arp, &arp(op, sha, from, tha, target)));
        } else if k < 14 && !run.asked.is_empty() && ethernet_medium {
            // The peer or the gateway answers a request that the interface made.
            let a = run.asked.remove(0);
            if a == PEER || a == GW {
                frame = Some(ethernet(MAC_ME, mac_of(a), EthernetProtocol::Arp, &arp(ArpOperation::Reply, mac_of(a), a, MAC_ME, ME)));
            }
        } else if k < 22 {
            // A ping, to us, to a broadcast address, or to a group.
            let from = r.pick(&[PEER, PEER, FAR, Ipv4Address::new(0, 0, 0, 0), NET_BROADCAST]);
            let to = r.pick(&[ME, ME, ME, NET_BROADCAST, Ipv4Address::BROADCAST, Ipv4Address::new(224, 0, 0, 1), SILENT, SECOND]);
            let request = r.chance(70);
            let ident = r.pick(&[0x77u16, 0x77, 1, 0xffff]);
            let data = pattern(r.below(100), r.below(70) as usize);
            let src_mac = if from == FAR { MAC_GW } else { MAC_PEER };
            let dst_mac = if to == ME || to == SECOND { MAC_ME } else { EthernetAddress::BROADCAST };
            let p = icmp_echo(from, to, request, ident, r.below(65536) as u16, &data);
            frame = Some(run.wrap(dst_mac, src_mac, EthernetProtocol::Ipv4, &p));
        } else if k < 32 {
            // UDP, to a socket's port or to a closed one.
            let from = r.pick(&[PEER, PEER, FAR]);
            let to = r.pick(&[ME, ME, ME, NET_BROADCAST, SECOND]);
            let port = r.pick(&[53u16, 53, 5000, 6000]);
            let len = r.pick(&[0usize, 1, 10, 100, 400, 1000]);
            let data = pattern(r.below(100), len);
            let src_mac = if from == FAR { MAC_GW } else { MAC_PEER };
            let dst_mac = if to == NET_BROADCAST { EthernetAddress::BROADCAST } else { MAC_ME };
            let mut p = udp_packet(from, to, r.pick(&[1000u16, 53, 65535]), port, &data);
            if r.chance(10) {
                // No checksum.
                p[26] = 0;
                p[27] = 0;
            }
            frame = Some(run.wrap(dst_mac, src_mac, EthernetProtocol::Ipv4, &p));
        } else if k < 35 {
            // A protocol that the interface doesn't know, or a first fragment.
            let mut p = ip_packet(PEER, ME, IpProtocol::Unknown(99), &pattern(3, r.below(700) as usize));
            if r.chance(30) {
                p[6] = 0x20;
                p[10] = 0;
                p[11] = 0;
                let c = !checksum(&p[..20]);
                p[10..12].copy_from_slice(&c.to_be_bytes());
            }
            frame = Some(run.wrap(MAC_ME, MAC_PEER, EthernetProtocol::Ipv4, &p));
        } else if k < 40 {
            // The peer opens a connection to port 80.
            let port = r.pick(&[4000u16, 4001]);
            let next: u32 = r.next() as u32;
            let flow = Flow { my_port: 80, peer: PEER, peer_port: port, next: next.wrapping_add(1), theirs: None, sent: 0 };
            run.flows.retain(|f| !(f.my_port == 80 && f.peer_port == port));
            run.flows.push(flow);
            let mss = if r.chance(70) { Some(r.pick(&[536u16, 1460, 100])) } else { None };
            let p = tcp_packet(PEER, ME, port, if r.chance(95) { 80 } else { 81 }, TcpControl::Syn, next, None, 8192, mss, &[]);
            frame = Some(run.wrap(MAC_ME, MAC_PEER, EthernetProtocol::Ipv4, &p));
        } else if k < 58 && !run.flows.is_empty() {
            // A segment on a connection: data, an acknowledgment, a FIN or a reset, or the answer to a SYN.
            let i = r.below(run.flows.len() as u64) as usize;
            let f = run.flows[i];
            let syn_ack = f.my_port == 49152 && f.sent == 0 && f.theirs.is_some() && r.chance(60);
            let control = if syn_ack {
                TcpControl::Syn
            } else {
                r.pick(&[TcpControl::None, TcpControl::None, TcpControl::Psh, TcpControl::Fin, TcpControl::Rst])
            };
            let len = if control == TcpControl::Rst || syn_ack { 0 } else { r.pick(&[0usize, 1, 10, 100, 500]) };
            let data = pattern(f.sent, len);
            let seq = if syn_ack { f.next.wrapping_sub(1) } else { f.next };
            let seq = if r.chance(10) { seq.wrapping_add(r.pick(&[1u32, 1000, 0x8000_0000])) } else { seq };
            let ack = if r.chance(8) { None } else { f.theirs.map(|x| x.wrapping_sub(r.pick(&[0u32, 0, 0, 1]))) };
            let window = r.pick(&[0u16, 100, 8192, 65535]);
            let src_mac = if f.peer == FAR { MAC_GW } else { MAC_PEER };
            let p = tcp_packet(f.peer, ME, f.peer_port, f.my_port, control, seq, ack, window, if syn_ack { Some(1460) } else { None }, &data);
            if !syn_ack {
                run.flows[i].next = f.next.wrapping_add(len as u32 + (control == TcpControl::Fin) as u32);
                run.flows[i].sent += len as u64;
            }
            let fr = run.wrap(MAC_ME, src_mac, EthernetProtocol::Ipv4, &p);
            if r.chance(15) {
                held.push(fr);
            } else {
                frame = Some(fr);
            }
        } else if k < 62 && !held.is_empty() {
            let i = r.below(held.len() as u64) as usize;
            frame = Some(held.remove(i));
        } else if k < 67 && !past.is_empty() {
            // A repeat, or a damaged copy, or a cut one, or one for another station.
            let i = r.below(past.len() as u64) as usize;
            let mut b = past[i].clone();
            let what = r.below(4);
            if what == 1 && b.len() > 1 {
                let at = 1 + r.below(b.len() as u64 - 1) as usize;
                b[at] ^= 1 + r.below(255) as u8;
            } else if what == 2 {
                let keep = r.below(b.len() as u64 + 1) as usize;
                b.truncate(keep);
            } else if what == 3 && ethernet_medium && b.len() >= 6 {
                b[..6].copy_from_slice(&MAC_OTHER.0);
            }
            frame = Some(b);
        } else if k < 70 {
            // The client connects, to the peer or far away.
            let to = r.pick(&[PEER, FAR, SILENT]);
            let cx = run.iface.context();
            let res = run.sockets.get_mut::<tcp::Socket>(run.tcp[1]).connect(cx, (IpAddress::Ipv4(to), 7), 49152);
            if res.is_ok() {
                run.flows.retain(|f| f.my_port != 49152);
                run.flows.push(Flow { my_port: 49152, peer: to, peer_port: 7, next: r.next() as u32, theirs: None, sent: 0 });
            }
            run.step(&format!("connect {}", u32::from(to)), match res {
                Ok(()) => "ok",
                Err(tcp::ConnectError::InvalidState) => "err state",
                Err(tcp::ConnectError::Unaddressable) => "err addr",
            });
        } else if k < 75 {
            let w = r.below(2) as usize;
            let len = r.pick(&[0usize, 1, 10, 100, 1000, 5000]);
            let data = pattern(run.sent_app[w], len);
            let res = run.sockets.get_mut::<tcp::Socket>(run.tcp[w]).send_slice(&data);
            let answer = match res {
                Ok(n) => {
                    run.sent_app[w] += n as u64;
                    format!("ok {n}")
                }
                Err(_) => "err state".to_string(),
            };
            run.step(&format!("tsend {w} {}", hex(&data)), &answer);
        } else if k < 79 {
            let w = r.below(2) as usize;
            let len = r.pick(&[0usize, 1, 10, 100, 5000]);
            let mut buf = vec![0u8; len];
            let res = run.sockets.get_mut::<tcp::Socket>(run.tcp[w]).recv_slice(&mut buf);
            let answer = match res {
                Ok(n) => format!("ok {n} {}", hex(&buf[..n])),
                Err(tcp::RecvError::Finished) => "err finished".to_string(),
                Err(tcp::RecvError::InvalidState) => "err state".to_string(),
            };
            run.step(&format!("trecv {w} {len}"), &answer);
        } else if k < 80 {
            let w = r.below(2) as usize;
            if r.chance(70) {
                run.sockets.get_mut::<tcp::Socket>(run.tcp[w]).close();
                run.step(&format!("tclose {w}"), ".");
            } else {
                run.sockets.get_mut::<tcp::Socket>(run.tcp[w]).abort();
                run.step(&format!("tabort {w}"), ".");
            }
        } else if k < 84 {
            let u = r.below(2) as usize;
            let to = r.pick(&[PEER, FAR, NET_BROADCAST, SILENT, Ipv4Address::new(0, 0, 0, 0)]);
            let port = r.pick(&[53u16, 7, 0]);
            let len = r.pick(&[0usize, 1, 10, 100, 500]);
            let data = pattern(r.below(50), len);
            let res = run.sockets.get_mut::<udp::Socket>(run.udp[u]).send_slice(&data, IpEndpoint::new(IpAddress::Ipv4(to), port));
            run.step(&format!("usend {u} {} {port} {}", u32::from(to), hex(&data)), match res {
                Ok(()) => "ok",
                Err(udp::SendError::Unaddressable) => "err addr",
                Err(udp::SendError::BufferFull) => "err full",
            });
        } else if k < 87 {
            let u = r.below(2) as usize;
            let len = r.pick(&[0usize, 10, 2000]);
            let mut buf = vec![0u8; len];
            let res = run.sockets.get_mut::<udp::Socket>(run.udp[u]).recv_slice(&mut buf);
            let answer = match res {
                Ok((n, m)) => {
                    let a = match m.endpoint.addr {
                        IpAddress::Ipv4(a) => u32::from(a),
                        #[allow(unreachable_patterns)]
                        _ => 0,
                    };
                    let l = match m.local_address {
                        Some(IpAddress::Ipv4(a)) => u32::from(a).to_string(),
                        _ => "-".to_string(),
                    };
                    format!("ok {n} {a} {} {l} {}", m.endpoint.port, hex(&buf[..n]))
                }
                Err(udp::RecvError::Exhausted) => "err exhausted".to_string(),
                Err(udp::RecvError::Truncated) => "err truncated".to_string(),
            };
            run.step(&format!("urecv {u} {len}"), &answer);
        } else if k < 90 {
            let to = r.pick(&[PEER, FAR, NET_BROADCAST, Ipv4Address::BROADCAST, SILENT]);
            let data = pattern(r.below(50), r.below(40) as usize);
            let mut m = vec![0u8; 8 + data.len()];
            m[0] = if r.chance(90) { 8 } else { 13 };
            m[4] = 0;
            m[5] = 0x77;
            m[7] = r.below(256) as u8;
            m[8..].copy_from_slice(&data);
            let res = run.sockets.get_mut::<icmp::Socket>(run.icmp).send_slice(&m, IpAddress::Ipv4(to));
            run.step(&format!("isend {} {}", u32::from(to), hex(&m)), match res {
                Ok(()) => "ok",
                Err(icmp::SendError::Unaddressable) => "err addr",
                Err(icmp::SendError::BufferFull) => "err full",
            });
        } else if k < 92 {
            let len = r.pick(&[0usize, 10, 2000]);
            let mut buf = vec![0u8; len];
            let res = run.sockets.get_mut::<icmp::Socket>(run.icmp).recv_slice(&mut buf);
            let answer = match res {
                Ok((n, IpAddress::Ipv4(a))) => format!("ok {n} {} {}", u32::from(a), hex(&buf[..n])),
                #[allow(unreachable_patterns)]
                Ok(_) => "ok v6".to_string(),
                Err(icmp::RecvError::Exhausted) => "err exhausted".to_string(),
                Err(icmp::RecvError::Truncated) => "err truncated".to_string(),
            };
            run.step(&format!("irecv {len}"), &answer);
        } else if k < 93 {
            let on = r.chance(50);
            if on {
                run.iface.routes_mut().add_default_ipv4_route(GW).unwrap();
            } else {
                run.iface.routes_mut().remove_default_ipv4_route();
            }
            run.step(&format!("gateway {}", on as u8), ".");
        } else {
            t += r.pick(&[0u64, 1, 1000, 200_000, 1_000_000, 3_000_000, 61_000_000]);
            run.poll(t, r.chance(10));
        }
        if let Some(f) = frame {
            past.push(f.clone());
            run.inject(f);
        }
        if r.chance(50) {
            t += r.pick(&[0u64, 1000, 20_000, 1_000_001]);
            run.poll(t, r.chance(5));
        }
    }
    *out = run.out;
}

fn main() {
    let cases: u64 = std::env::args().nth(1).map_or(2000, |s| s.parse().expect("a number of cases"));
    let mut out = Vec::new();
    for n in 0..cases {
        case(n, &mut out);
    }
    std::io::stdout().write_all(&out).unwrap();
    eprintln!("{cases} cases");
}
