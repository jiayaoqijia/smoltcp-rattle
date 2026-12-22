// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Runs scripts of segments and calls through one TCP socket of `smoltcp` 0.14.0, behind its own `Interface` on an
//! IPv4 device of medium IP, and writes each step with the crate's answers, for tests/tcp_test to replay. A peer at
//! 10.0.0.2 talks to the socket at 10.0.0.1. It sends in order and out of order, repeats segments, damages them, and
//! sometimes sends segments with wrong numbers or flags. The lines of a case:
//!
//! ```text
//! case N RX TX                         a socket with buffers of RX and TX bytes
//! iss A B C ...                        the initial sequence numbers that the interface draws, in order
//! o OP ARGS...                         a step, then its answer:
//! = ANSWER
//! s STATE SEND_QUEUE RECV_QUEUE POLL   the socket after it; POLL is the time to poll at, or `-`
//! ```
//!
//! Steps: `keepalive MS|-`, `timeout MS|-`, `nagle 0|1`, `ackdelay MS|-`, `listen PORT`, `connect PORT LOCAL`,
//! `send N` (N bytes of the pattern), `recv N`, `close`, `abort`, `inject HEX`, and `poll MICROS`, whose answer is
//! the packets that the interface sent, in order.

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::*;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io::Write;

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

// The interface's own generator, as smoltcp's `rand.rs` has it, to know the sequence numbers it will draw.
struct Rand(u64);

impl Rand {
    fn u32(&mut self) -> u32 {
        let s = self.0.wrapping_mul(0xbb2efcec3c39611d).wrapping_add(0x7590ef39);
        self.0 = s;
        let shift = 29 - (s >> 61);
        (s >> shift) as u32
    }
    fn u16(&mut self) -> u16 {
        let n = self.u32();
        (n ^ (n >> 16)) as u16
    }
}

fn drawn(seed: u64, n: usize) -> Vec<u32> {
    let mut r = Rand(seed);
    // What `Interface::new` draws with the crate's default features, before any socket.
    while r.u32() & 0xff == 0 {}
    while r.u16() == 0 {}
    while r.u16() == 0 {}
    (0..n).map(|_| r.u32()).collect()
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
        Some(Tx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = 1500;
        c
    }
}

const ME: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const PEER: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);

fn packet(repr: &TcpRepr) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let tcp_len = repr.buffer_len();
    let ip = Ipv4Repr { src_addr: PEER, dst_addr: ME, next_header: IpProtocol::Tcp, payload_len: tcp_len, hop_limit: 64 };
    let mut b = vec![0u8; 20 + tcp_len];
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut b[..]), &caps);
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut b[20..]),
        &IpAddress::Ipv4(PEER),
        &IpAddress::Ipv4(ME),
        &caps,
    );
    b
}

// What the peer learns from a packet that the socket sent: its control, sequence number, length and window.
fn seen(b: &[u8]) -> Option<(TcpControl, u32, usize, u16, Option<u32>)> {
    let caps = ChecksumCapabilities::default();
    let ip = Ipv4Packet::new_checked(b).ok()?;
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let r = TcpRepr::parse(&tcp, &IpAddress::Ipv4(ME), &IpAddress::Ipv4(PEER), &caps).ok()?;
    Some((r.control, r.seq_number.0 as u32, r.segment_len(), r.window_len, r.ack_number.map(|a| a.0 as u32)))
}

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

struct Peer {
    next: u32,
    sent_bytes: u64,
    sock_isn: Option<u32>,
    sock_high: u32,
    window: u16,
    opened: bool,
    held: Vec<Vec<u8>>,
    past: Vec<Vec<u8>>,
}

struct Run {
    out: Vec<u8>,
    iface: Interface,
    dev: Dev,
    sockets: SocketSet<'static>,
    handle: smoltcp::iface::SocketHandle,
    now: u64,
    sent_app: u64,
    isns: Vec<u32>,
}

impl Run {
    fn sock(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.handle)
    }

    fn status(&mut self) {
        let now = Instant::from_micros(self.now as i64);
        let poll = match self.iface.poll_at(now, &self.sockets) {
            Some(t) => format!("{}", t.total_micros()),
            None => "-".to_string(),
        };
        let s = self.sockets.get::<tcp::Socket>(self.handle);
        writeln!(self.out, "s {} {} {} {}", state_name(s.state()), s.send_queue(), s.recv_queue(), poll).unwrap();
    }

    fn step(&mut self, op: &str, answer: &str) {
        writeln!(self.out, "o {op}").unwrap();
        writeln!(self.out, "= {answer}").unwrap();
        self.status();
    }

    fn poll(&mut self, peer: &mut Peer, t: u64) -> Vec<Vec<u8>> {
        self.now = t;
        self.iface.poll(Instant::from_micros(t as i64), &mut self.dev, &mut self.sockets);
        let sent: Vec<Vec<u8>> = self.dev.tx.drain(..).collect();
        for b in &sent {
            if let Some((control, seq, len, _win, _ack)) = seen(b) {
                if control == TcpControl::Syn {
                    peer.sock_isn = Some(seq);
                    if !self.isns.contains(&seq) {
                        eprintln!("an initial sequence number that the generator didn't give: {seq}");
                        std::process::exit(2);
                    }
                }
                let end = seq.wrapping_add(len as u32);
                if peer.sock_isn.is_some() && (end.wrapping_sub(peer.sock_high) as i32) > 0 {
                    peer.sock_high = end;
                }
            }
        }
        let words: Vec<String> = sent.iter().map(|b| hex(b)).collect();
        let answer = if words.is_empty() { ".".to_string() } else { words.join(" ") };
        self.step(&format!("poll {t}"), &answer);
        sent
    }

    fn inject(&mut self, b: Vec<u8>) {
        let op = format!("inject {}", hex(&b));
        self.dev.rx.push_back(b);
        self.step(&op, ".");
    }
}

fn pattern(start: u64, n: usize) -> Vec<u8> {
    (0..n as u64).map(|k| ((start + k) % 251) as u8).collect()
}

fn segment(peer: &Peer, control: TcpControl, seq: u32, ack: Option<u32>, payload: &'static [u8]) -> TcpRepr<'static> {
    TcpRepr {
        src_port: 0,
        dst_port: 0,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: peer.window,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    }
}

fn leak(v: Vec<u8>) -> &'static [u8] {
    Box::leak(v.into_boxed_slice())
}

fn case(n: u64, out: &mut Vec<u8>) {
    let mut r = Random(n.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x5eed);
    let rx = r.pick(&[1usize, 16, 64, 300, 1024, 4096, 65535, 70000, 300000]);
    let tx = r.pick(&[1usize, 16, 64, 300, 1024, 4096, 65535, 70000]);
    let seed = r.next();
    let isns = drawn(seed, 8);
    let mut dev = Dev { rx: VecDeque::new(), tx: Vec::new() };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = seed;
    let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(ME), 24)).unwrap();
    });
    let mut sockets = SocketSet::new(vec![]);
    let socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; rx]), tcp::SocketBuffer::new(vec![0; tx]));
    let handle = sockets.add(socket);
    writeln!(out, "case {n} {rx} {tx}").unwrap();
    writeln!(out, "iss {}", isns.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")).unwrap();
    let mut run = Run { out: std::mem::take(out), iface, dev, sockets, handle, now: 0, sent_app: 0, isns };
    let mut peer = Peer {
        next: r.next() as u32,
        sent_bytes: 0,
        sock_isn: None,
        sock_high: 0,
        window: r.pick(&[0u16, 1, 100, 1000, 8192, 65535]),
        opened: false,
        held: Vec::new(),
        past: Vec::new(),
    };
    let peer_port: u16 = r.pick(&[1u16, 80, 4000, 65535]);
    let my_port: u16 = r.pick(&[80u16, 443, 49152]);

    // Settings before the connection.
    if r.chance(30) {
        let v = if r.chance(70) { Some(r.pick(&[1u64, 50, 1000, 30000])) } else { None };
        run.sock().set_keep_alive(v.map(Duration::from_millis));
        run.step(&format!("keepalive {}", v.map_or("-".to_string(), |x| x.to_string())), ".");
    }
    if r.chance(30) {
        let v = if r.chance(70) { Some(r.pick(&[1u64, 100, 2000, 60000])) } else { None };
        run.sock().set_timeout(v.map(Duration::from_millis));
        run.step(&format!("timeout {}", v.map_or("-".to_string(), |x| x.to_string())), ".");
    }
    if r.chance(30) {
        let v = r.chance(50);
        run.sock().set_nagle_enabled(v);
        run.step(&format!("nagle {}", v as u8), ".");
    }
    if r.chance(30) {
        let v = if r.chance(70) { Some(r.pick(&[0u64, 1, 10, 200])) } else { None };
        run.sock().set_ack_delay(v.map(Duration::from_millis));
        run.step(&format!("ackdelay {}", v.map_or("-".to_string(), |x| x.to_string())), ".");
    }

    let active = r.chance(50);
    if active {
        let cx = run.iface.context();
        let res = run.sockets.get_mut::<tcp::Socket>(run.handle).connect(cx, (IpAddress::Ipv4(PEER), peer_port), my_port);
        run.step(&format!("connect {peer_port} {my_port}"), match res {
            Ok(()) => "ok",
            Err(tcp::ConnectError::InvalidState) => "err state",
            Err(tcp::ConnectError::Unaddressable) => "err addr",
        });
    } else {
        let res = run.sock().listen(my_port);
        run.step(&format!("listen {my_port}"), match res {
            Ok(()) => "ok",
            Err(tcp::ListenError::InvalidState) => "err state",
            Err(tcp::ListenError::Unaddressable) => "err addr",
        });
    }

    let mut t: u64 = 0;
    let steps = 10 + r.below(50);
    for _ in 0..steps {
        let mss = r.pick(&[1usize, 10, 100, 536, 1460]);
        let ack = peer.sock_isn.map(|_| peer.sock_high);
        let opening = !peer.opened && (!active || peer.sock_isn.is_some()) && r.chance(70);
        let k = if opening { 0 } else { 4 + r.below(96) };
        if k < 4 || (k < 6 && r.chance(30)) {
            // A SYN, as the peer opens or answers.
            let mut s = segment(&peer, TcpControl::Syn, peer.next, if active { ack } else { None }, &[]);
            if r.chance(70) { s.max_seg_size = Some(r.pick(&[0u16, 1, 48, 536, 1460, 65535])); }
            if r.chance(50) { s.window_scale = Some(r.pick(&[0u8, 1, 7, 14, 15])); }
            s.sack_permitted = r.chance(40);
            s.src_port = peer_port;
            s.dst_port = if r.chance(95) { my_port } else { 9 };
            let b = packet(&s);
            if k < 4 {
                peer.next = peer.next.wrapping_add(1);
                peer.opened = true;
            }
            peer.past.push(b.clone());
            run.inject(b);
        } else if k < 40 {
            // Data in order, perhaps with a FIN.
            let len = r.below(mss as u64 + 1) as usize;
            let data = pattern(peer.sent_bytes, len);
            let fin = r.chance(8);
            let mut s = segment(&peer, if fin { TcpControl::Fin } else if r.chance(30) { TcpControl::Psh } else { TcpControl::None }, peer.next, ack, leak(data));
            s.src_port = peer_port;
            s.dst_port = my_port;
            let b = packet(&s);
            if r.chance(20) {
                // Held back, to arrive later and out of order.
                peer.held.push(b);
            } else {
                peer.past.push(b.clone());
                run.inject(b);
            }
            peer.next = peer.next.wrapping_add(len as u32 + fin as u32);
            peer.sent_bytes += len as u64;
        } else if k < 46 && !peer.held.is_empty() {
            let i = r.below(peer.held.len() as u64) as usize;
            let b = peer.held.remove(i);
            peer.past.push(b.clone());
            run.inject(b);
        } else if k < 52 && !peer.past.is_empty() {
            // A repeat, or a damaged copy.
            let i = r.below(peer.past.len() as u64) as usize;
            let mut b = peer.past[i].clone();
            if r.chance(50) && b.len() > 1 {
                let at = 1 + r.below(b.len() as u64 - 1) as usize;
                b[at] ^= 1 + r.below(255) as u8;
            }
            run.inject(b);
        } else if k < 56 {
            // Wrong numbers or flags.
            let control = r.pick(&[TcpControl::None, TcpControl::Psh, TcpControl::Syn, TcpControl::Fin, TcpControl::Rst]);
            let seq = peer.next.wrapping_add(r.pick(&[0u32, 1, 100, 65536, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff]));
            let a = if r.chance(20) { None } else { Some(peer.sock_high.wrapping_add(r.pick(&[0u32, 1, 2, 1000, 0xffff_ffff, 0x8000_0000]))) };
            let len = r.below(20) as usize;
            let mut s = segment(&peer, control, seq, a, leak(pattern(7, len)));
            s.src_port = peer_port;
            s.dst_port = my_port;
            run.inject(packet(&s));
        } else if k < 62 {
            // An acknowledgment alone, with a new window.
            peer.window = r.pick(&[0u16, 1, 100, 1000, 8192, 65535]);
            let mut s = segment(&peer, TcpControl::None, peer.next, ack.map(|a| a.wrapping_sub(r.pick(&[0u32, 0, 0, 1, 5]))), &[]);
            s.src_port = peer_port;
            s.dst_port = my_port;
            run.inject(packet(&s));
        } else if k < 62 && r.chance(30) {
            let mut s = segment(&peer, TcpControl::Rst, peer.next, ack, &[]);
            s.src_port = peer_port;
            s.dst_port = my_port;
            run.inject(packet(&s));
        } else if k < 72 {
            let len = r.pick(&[0usize, 1, 10, 100, 1000, 5000]);
            let data = pattern(run.sent_app, len);
            let res = run.sock().send_slice(&data);
            let answer = match res {
                Ok(n) => {
                    run.sent_app += n as u64;
                    format!("ok {n}")
                }
                Err(_) => "err state".to_string(),
            };
            run.step(&format!("send {len}"), &answer);
        } else if k < 82 {
            let len = r.pick(&[0usize, 1, 10, 100, 1000, 70000]);
            let mut buf = vec![0u8; len];
            let res = run.sock().recv_slice(&mut buf);
            let answer = match res {
                Ok(n) => format!("ok {n} {}", hex(&buf[..n])),
                Err(tcp::RecvError::Finished) => "err finished".to_string(),
                Err(tcp::RecvError::InvalidState) => "err state".to_string(),
            };
            run.step(&format!("recv {len}"), &answer);
        } else if k < 84 && r.chance(60) {
            run.sock().close();
            run.step("close", ".");
        } else if k < 85 && r.chance(30) {
            run.sock().abort();
            run.step("abort", ".");
        } else {
            t += r.pick(&[0u64, 1, 1000, 10_000, 200_000, 1_000_000, 3_000_000, 70_000_000]);
            run.poll(&mut peer, t);
        }
        if r.chance(60) {
            t += r.pick(&[0u64, 1000, 20_000]);
            run.poll(&mut peer, t);
        }
    }
    *out = run.out;
}

fn main() {
    let cases: u64 = std::env::args().nth(1).map_or(3000, |s| s.parse().expect("a number of cases"));
    let mut out = Vec::new();
    for n in 0..cases {
        case(n, &mut out);
    }
    std::io::stdout().write_all(&out).unwrap();
    eprintln!("{cases} cases");
}
