// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Replays the file named on the command line, which tests/oracle wrote with the crate's own `Interface`
// (`cargo run --release --bin iface`), through this library's `Interface` and sockets, and compares each answer: the
// frames sent at each poll, and what each call on a socket gave, and the states and queues after each step. The
// first lines of tests/oracle/src/bin/iface.rs say how to read it.

use std::collections::VecDeque;
use smoltcp::IpAddress;
use iface::{Device, Interface, Medium, SocketSet};
use packet::PacketBuffer;
use tcp::{ConnectError, RecvError, State};
use udp::{IpEndpoint, IpListenEndpoint, UdpMetadata};

const ME: u32 = 0x0a000001;
const SECOND: u32 = 0xac100001;
const GW: u32 = 0x0a0000fe;

struct Dev {
    medium: Medium,
    mtu: usize,
    full: bool,
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

impl Device for Dev {
    fn medium(&self) -> Medium {
        self.medium
    }
    fn mtu(&self) -> usize {
        self.mtu
    }
    fn receive(&mut self, _now: u64) -> Option<Vec<u8>> {
        self.rx.pop_front()
    }
    fn transmit(&mut self, _now: u64) -> bool {
        !self.full
    }
    fn send(&mut self, frame: Vec<u8>) {
        self.tx.push(frame);
    }
}

fn words(line: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut word: Vec<u8> = Vec::new();
    for &c in line {
        if c == b' ' {
            if !word.is_empty() {
                out.push(word);
                word = Vec::new();
            }
        } else {
            word.push(c);
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

fn num(w: &[u8]) -> u64 {
    let mut v: u64 = 0;
    for &c in w {
        v = v * 10 + (c - b'0') as u64;
    }
    v
}

fn nibble(c: u8) -> u8 {
    if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
}

fn unhex(w: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if w == b"." {
        return out;
    }
    let mut i = 0;
    while i + 1 < w.len() {
        out.push(16 * nibble(w[i]) + nibble(w[i + 1]));
        i += 2;
    }
    out
}

fn hexed(b: &[u8]) -> Vec<u8> {
    let digits = b"0123456789abcdef";
    let mut out: Vec<u8> = Vec::new();
    for &x in b {
        out.push(digits[(x / 16) as usize]);
        out.push(digits[(x % 16) as usize]);
    }
    if b.is_empty() {
        out.push(b'.');
    }
    out
}

fn text(n: u64) -> Vec<u8> {
    format!("{}", n).into_bytes()
}

fn add(out: &mut Vec<u8>, part: &[u8]) {
    for &c in part {
        out.push(c);
    }
}

fn state_name(s: State) -> &'static [u8] {
    match s {
        State::Closed => b"closed",
        State::Listen => b"listen",
        State::SynSent => b"syn-sent",
        State::SynReceived => b"syn-received",
        State::Established => b"established",
        State::FinWait1 => b"fin-wait-1",
        State::FinWait2 => b"fin-wait-2",
        State::CloseWait => b"close-wait",
        State::Closing => b"closing",
        State::LastAck => b"last-ack",
        State::TimeWait => b"time-wait",
    }
}

struct Run {
    iface: Interface,
    dev: Dev,
    sockets: SocketSet,
    // Where each of the five sockets is in its kind's list: TCP 0 and 1, UDP 0 and 1, ICMP.
    tcp: [usize; 2],
    udp: [usize; 2],
    icmp: usize,
}

impl Run {
    fn status(&self) -> Vec<u8> {
        let a = &self.sockets.tcp[self.tcp[0]];
        let b = &self.sockets.tcp[self.tcp[1]];
        let u0 = &self.sockets.udp[self.udp[0]];
        let u1 = &self.sockets.udp[self.udp[1]];
        let i = &self.sockets.icmp[self.icmp];
        let mut s: Vec<u8> = Vec::new();
        add(&mut s, b"s ");
        add(&mut s, state_name(a.state()));
        add(&mut s, b" ");
        add(&mut s, state_name(b.state()));
        let nums = [
            a.recv_queue() as u64,
            a.send_queue() as u64,
            b.recv_queue() as u64,
            b.send_queue() as u64,
            u0.recv_queue() as u64,
            u0.send_queue() as u64,
            u1.recv_queue() as u64,
            u1.send_queue() as u64,
            i.recv_queue() as u64 + 100000 * i.send_queue() as u64,
        ];
        for n in nums {
            add(&mut s, b" ");
            add(&mut s, &text(n));
        }
        s
    }
}

fn buffer(n: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    v.resize(n, 0);
    v
}

fn digit(w: &[u8], i: usize) -> usize {
    (w[i] - b'0') as usize
}

fn start(w: &[Vec<u8>], s: &[Vec<u8>]) -> Run {
    let medium = if w[2] == b"ethernet" { Medium::Ethernet } else { Medium::Ip };
    let mtu = num(&w[3]) as usize;
    let seed = num(&w[4]);
    let mut iface = Interface::new(medium, 0x020000000001, seed, 0).expect("a unicast address");
    iface.add_ipv4_addr(ME, 24);
    if w[6] == b"1" {
        iface.add_ipv4_addr(SECOND, 12);
    }
    if w[5] == b"1" {
        iface.set_gateway(Some(GW));
    }
    let mut sockets = SocketSet::new();
    let order = &s[1];
    let n: Vec<usize> = s[2..].iter().map(|x| num(x) as usize).collect();
    let mut tcp = [0usize; 2];
    let mut udp = [0usize; 2];
    let mut icmp = 0usize;
    for k in 0..order.len() {
        let which = digit(order, k);
        if which <= 1 {
            let mut t = tcp::Socket::new(buffer(n[2 * which]), buffer(n[2 * which + 1])).expect("small buffers");
            if which == 0 {
                t.listen(None, 80).expect("a port");
            }
            tcp[which] = sockets.add_tcp(t).index;
        } else if which <= 3 {
            let i = which - 2;
            let mut u = udp::Socket::new(PacketBuffer::new(n[4 + 2 * i], buffer(n[5 + 2 * i])),
                                         PacketBuffer::new(n[4 + 2 * i], buffer(n[5 + 2 * i])));
            if i == 0 {
                u.bind(IpListenEndpoint { addr: None, port: 53 }).expect("a port");
            } else {
                u.bind(IpListenEndpoint { addr: Some(IpAddress::Ipv4(ME)), port: 5000 }).expect("a port");
            }
            udp[i] = sockets.add_udp(u).index;
        } else {
            let mut c = icmp::Socket::new(PacketBuffer::new(n[8], buffer(n[9])), PacketBuffer::new(n[8], buffer(n[9])));
            c.bind(icmp::Endpoint::Ident(0x77)).expect("an ident");
            icmp = sockets.add_icmp(c).index;
        }
    }
    let dev = Dev { medium, mtu, full: false, rx: VecDeque::new(), tx: Vec::new() };
    Run { iface, dev, sockets, tcp, udp, icmp }
}

fn addr(n: Option<IpAddress>) -> Vec<u8> {
    match n {
        Some(IpAddress::Ipv4(a)) => text(a as u64),
        _ => b"-".to_vec(),
    }
}

fn step(f: &mut Run, w: &[Vec<u8>]) -> Vec<u8> {
    let op = &w[1];
    let mut answer: Vec<u8> = Vec::new();
    if op == b"inject" {
        f.dev.rx.push_back(unhex(&w[2]));
        add(&mut answer, b".");
    } else if op == b"poll" {
        f.dev.full = w[3] == b"1";
        f.iface.poll(num(&w[2]), &mut f.dev, &mut f.sockets);
        let frames = std::mem::take(&mut f.dev.tx);
        if frames.is_empty() {
            add(&mut answer, b".");
        }
        let mut first = true;
        for p in &frames {
            if !first {
                add(&mut answer, b" ");
            }
            first = false;
            add(&mut answer, &hexed(p));
        }
    } else if op == b"connect" {
        let to = IpAddress::Ipv4(num(&w[2]) as u32);
        match f.iface.connect(&mut f.sockets, f.tcp[1], to, 7, 49152) {
            Ok(()) => add(&mut answer, b"ok"),
            Err(ConnectError::ConnectInvalidState) => add(&mut answer, b"err state"),
            Err(ConnectError::ConnectUnaddressable) => add(&mut answer, b"err addr"),
        }
    } else if op == b"tsend" {
        let k = f.tcp[num(&w[2]) as usize];
        let data = unhex(&w[3]);
        match f.sockets.tcp[k].send_slice(&data) {
            Ok(n) => {
                add(&mut answer, b"ok ");
                add(&mut answer, &text(n as u64));
            }
            Err(_) => add(&mut answer, b"err state"),
        }
    } else if op == b"trecv" {
        let k = f.tcp[num(&w[2]) as usize];
        let mut buf = buffer(num(&w[3]) as usize);
        match f.sockets.tcp[k].recv_slice(&mut buf) {
            Ok(n) => {
                add(&mut answer, b"ok ");
                add(&mut answer, &text(n as u64));
                add(&mut answer, b" ");
                add(&mut answer, &hexed(&buf[..n]));
            }
            Err(RecvError::Finished) => add(&mut answer, b"err finished"),
            Err(RecvError::RecvInvalidState) => add(&mut answer, b"err state"),
        }
    } else if op == b"tclose" {
        let k = f.tcp[num(&w[2]) as usize];
        f.sockets.tcp[k].close();
        add(&mut answer, b".");
    } else if op == b"tabort" {
        let k = f.tcp[num(&w[2]) as usize];
        f.sockets.tcp[k].abort();
        add(&mut answer, b".");
    } else if op == b"usend" {
        let k = f.udp[num(&w[2]) as usize];
        let to = IpEndpoint { addr: IpAddress::Ipv4(num(&w[3]) as u32), port: num(&w[4]) as u16 };
        let data = unhex(&w[5]);
        match f.sockets.udp[k].send_slice(&data, UdpMetadata { endpoint: to, local_address: None }) {
            Ok(()) => add(&mut answer, b"ok"),
            Err(udp::SendError::Unaddressable) => add(&mut answer, b"err addr"),
            Err(udp::SendError::BufferFull) => add(&mut answer, b"err full"),
        }
    } else if op == b"urecv" {
        let k = f.udp[num(&w[2]) as usize];
        let mut buf = buffer(num(&w[3]) as usize);
        match f.sockets.udp[k].recv_slice(&mut buf) {
            Ok((n, m)) => {
                add(&mut answer, b"ok ");
                add(&mut answer, &text(n as u64));
                add(&mut answer, b" ");
                let a = match m.endpoint.addr {
                    IpAddress::Ipv4(a) => a as u64,
                    IpAddress::Ipv6(_) => 0,
                };
                add(&mut answer, &text(a));
                add(&mut answer, b" ");
                add(&mut answer, &text(m.endpoint.port as u64));
                add(&mut answer, b" ");
                add(&mut answer, &addr(m.local_address));
                add(&mut answer, b" ");
                add(&mut answer, &hexed(&buf[..n]));
            }
            Err(udp::RecvError::Exhausted) => add(&mut answer, b"err exhausted"),
            Err(udp::RecvError::Truncated) => add(&mut answer, b"err truncated"),
        }
    } else if op == b"isend" {
        let to = IpAddress::Ipv4(num(&w[2]) as u32);
        let data = unhex(&w[3]);
        match f.sockets.icmp[f.icmp].send_slice(&data, to) {
            Ok(()) => add(&mut answer, b"ok"),
            Err(udp::SendError::Unaddressable) => add(&mut answer, b"err addr"),
            Err(udp::SendError::BufferFull) => add(&mut answer, b"err full"),
        }
    } else if op == b"irecv" {
        let mut buf = buffer(num(&w[2]) as usize);
        match f.sockets.icmp[f.icmp].recv_slice(&mut buf) {
            Ok((n, a)) => {
                add(&mut answer, b"ok ");
                add(&mut answer, &text(n as u64));
                add(&mut answer, b" ");
                add(&mut answer, &addr(Some(a)));
                add(&mut answer, b" ");
                add(&mut answer, &hexed(&buf[..n]));
            }
            Err(udp::RecvError::Exhausted) => add(&mut answer, b"err exhausted"),
            Err(udp::RecvError::Truncated) => add(&mut answer, b"err truncated"),
        }
    } else if op == b"gateway" {
        f.iface.set_gateway(if w[2] == b"1" { Some(GW) } else { None });
        add(&mut answer, b".");
    }
    answer
}

fn main() {
    let path = std::env::args().nth(1).expect("a file of cases");
    let data = std::fs::read(path).expect("readable cases");
    let mut lines: Vec<&[u8]> = Vec::new();
    for line in data.split(|&c| c == b'\n') {
        if !line.is_empty() {
            lines.push(line);
        }
    }
    let mut cases = 0u64;
    let mut steps = 0u64;
    let mut failed = 0u64;
    let mut failed_cases = 0u64;
    let mut failed_case = false;
    let mut run: Option<Run> = None;
    let mut i = 0;
    while i < lines.len() {
        let w = words(lines[i]);
        if w[0] == b"case" {
            cases += 1;
            failed_case = false;
            run = Some(start(&w, &words(lines[i + 1])));
            i += 2;
            continue;
        }
        let f = match &mut run {
            Some(f) => f,
            None => panic!("a step before a case"),
        };
        steps += 1;
        let answer = step(f, &w);
        let want = &lines[i + 1][2..];
        let want_s = &lines[i + 2][..];
        let got_s = f.status();
        if answer.as_slice() != want || got_s.as_slice() != want_s {
            failed += 1;
            if !failed_case {
                failed_case = true;
                failed_cases += 1;
                if failed_cases <= 10 {
                    println!("case {} step: {}", cases - 1, String::from_utf8_lossy(&lines[i][..lines[i].len().min(300)]));
                    println!("  wanted {}", String::from_utf8_lossy(&want[..want.len().min(600)]));
                    println!("  got    {}", String::from_utf8_lossy(&answer[..answer.len().min(600)]));
                    println!("  wanted {}", String::from_utf8_lossy(want_s));
                    println!("  got    {}", String::from_utf8_lossy(&got_s));
                }
            }
        }
        i += 3;
    }
    println!("{} cases, {} steps", cases, steps);
    println!("{} steps passed, {} failed, in {} cases", steps - failed, failed, failed_cases);
}
