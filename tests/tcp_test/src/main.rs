// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Replays the file named on the command line, which tests/oracle wrote with the crate's own interface and TCP socket
// (`cargo run --release --bin tcp`), through this library's socket, and compares each answer and each state. The
// first lines of tests/oracle/src/bin/tcp.rs say how to read it. Like the crate's interface, this one has the address
// 10.0.0.1 on a device of medium IP with an MTU of 1500, hands each IPv4 packet for it to the socket if the socket
// takes it, answers others with a reset, and then lets the socket send until it has nothing more.

use smoltcp::{Control, IpAddress, Ipv4Repr, TcpRepr};
use tcp::{ConnectError, ListenError, Outgoing, PollAt, RecvError, Socket, State};

const ME: u32 = 0x0a000001;
const PEER: u32 = 0x0a000002;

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

// The bytes of a segment, as the crate's interface sends it: an IPv4 header, then the TCP header and the payload.
fn emitted(o: &Outgoing) -> Vec<u8> {
    let hl = o.repr.header_len();
    let tcp_len = hl + o.payload.len();
    let mut b: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < 20 + tcp_len {
        b.push(0);
        i += 1;
    }
    let (src, dst) = match (o.src_addr, o.dst_addr) {
        (IpAddress::Ipv4(s), IpAddress::Ipv4(d)) => (s, d),
        _ => (0, 0),
    };
    let ip = Ipv4Repr { src_addr: src, dst_addr: dst, next_header: 6, payload_len: tcp_len, hop_limit: o.hop_limit };
    let _ = ip.emit(&mut b);
    let mut k = 0;
    while k < o.payload.len() {
        b[20 + hl + k] = o.payload[k];
        k += 1;
    }
    let _ = o.repr.emit(&mut b[20..], o.src_addr, o.dst_addr);
    b
}

struct Iface {
    sock: Socket,
    isns: Vec<u32>,
    next_isn: usize,
    now: u64,
    sent_app: u64,
}

impl Iface {
    fn isn(&self) -> u32 {
        if self.next_isn < self.isns.len() { self.isns[self.next_isn] } else { 0 }
    }

    // The crate's `process_ipv4` and `process_tcp`, for this one socket.
    fn ingress(&mut self, packet: &[u8], out: &mut Vec<Vec<u8>>) {
        let (ip, off) = match Ipv4Repr::parse(packet) {
            Ok(x) => x,
            Err(_) => return,
        };
        if ip.dst_addr != ME || ip.next_header != 6 || ip.src_addr == 0 {
            return;
        }
        let body = &packet[off..off + ip.payload_len];
        let src = IpAddress::Ipv4(ip.src_addr);
        let dst = IpAddress::Ipv4(ip.dst_addr);
        let (repr, hl) = match TcpRepr::parse(src, dst, body) {
            Ok(x) => x,
            Err(_) => return,
        };
        let payload = &body[hl..];
        if self.sock.accepts(src, dst, &repr) {
            let before = self.sock.state();
            let reply = self.sock.process(self.now, self.isn(), src, dst, &repr, payload);
            if before == State::Listen && self.sock.state() == State::SynReceived {
                self.next_isn += 1;
            }
            match reply {
                Some(o) => out.push(emitted(&o)),
                None => {}
            }
            return;
        }
        match repr.control {
            Control::Rst => {}
            _ => out.push(emitted(&tcp::rst_reply(src, dst, &repr, payload.len()))),
        }
    }

    fn egress(&mut self, out: &mut Vec<Vec<u8>>) {
        let mut fuel = 1000;
        while fuel > 0 {
            match self.sock.dispatch(self.now, 1500, true, true) {
                Some(o) => out.push(emitted(&o)),
                None => return,
            }
            fuel -= 1;
        }
    }

    fn status(&self) -> Vec<u8> {
        let mut s: Vec<u8> = Vec::new();
        add(&mut s, b"s ");
        add(&mut s, state_name(self.sock.state()));
        add(&mut s, b" ");
        add(&mut s, &text(self.sock.send_queue() as u64));
        add(&mut s, b" ");
        add(&mut s, &text(self.sock.recv_queue() as u64));
        add(&mut s, b" ");
        match self.sock.poll_at(self.now, 1500) {
            PollAt::Now => add(&mut s, b"0"),
            PollAt::Time(t) => add(&mut s, &text(t)),
            PollAt::Ingress => add(&mut s, b"-"),
        }
        s
    }
}

fn millis(w: &[u8]) -> Option<u64> {
    if w == b"-" { None } else { Some(num(w) * 1000) }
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
    let mut failed_case = false;
    let mut iface: Option<Iface> = None;
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let w = words(lines[i]);
        if w[0] == b"case" {
            cases += 1;
            failed_case = false;
            pending = Vec::new();
            let rx = num(&w[2]) as usize;
            let tx = num(&w[3]) as usize;
            let mut isns: Vec<u32> = Vec::new();
            for x in &words(lines[i + 1])[1..] {
                isns.push(num(x) as u32);
            }
            let mut rxb: Vec<u8> = Vec::new();
            rxb.resize(rx, 0);
            let mut txb: Vec<u8> = Vec::new();
            txb.resize(tx, 0);
            iface = Some(Iface { sock: Socket::new(rxb, txb).expect("small buffers"), isns, next_isn: 0, now: 0, sent_app: 0 });
            i += 2;
            continue;
        }
        let f = match &mut iface {
            Some(f) => f,
            None => panic!("a step before a case"),
        };
        steps += 1;
        let op = &w[1];
        let mut answer: Vec<u8> = Vec::new();
        if op == b"keepalive" {
            f.sock.set_keep_alive(millis(&w[2]));
            add(&mut answer, b".");
        } else if op == b"timeout" {
            f.sock.set_timeout(millis(&w[2]));
            add(&mut answer, b".");
        } else if op == b"nagle" {
            f.sock.set_nagle_enabled(w[2] == b"1");
            add(&mut answer, b".");
        } else if op == b"ackdelay" {
            f.sock.set_ack_delay(millis(&w[2]));
            add(&mut answer, b".");
        } else if op == b"listen" {
            match f.sock.listen(None, num(&w[2]) as u16) {
                Ok(()) => add(&mut answer, b"ok"),
                Err(ListenError::ListenInvalidState) => add(&mut answer, b"err state"),
                Err(ListenError::ListenUnaddressable) => add(&mut answer, b"err addr"),
            }
        } else if op == b"connect" {
            let isn = f.isn();
            let res = f.sock.connect(IpAddress::Ipv4(PEER), num(&w[2]) as u16, None, num(&w[3]) as u16, Some(IpAddress::Ipv4(ME)), isn);
            match res {
                Ok(()) => {
                    f.next_isn += 1;
                    add(&mut answer, b"ok");
                }
                Err(ConnectError::ConnectInvalidState) => add(&mut answer, b"err state"),
                Err(ConnectError::ConnectUnaddressable) => add(&mut answer, b"err addr"),
            }
        } else if op == b"send" {
            let n = num(&w[2]);
            let mut d: Vec<u8> = Vec::new();
            let mut k = 0;
            while k < n {
                d.push(((f.sent_app + k) % 251) as u8);
                k += 1;
            }
            match f.sock.send_slice(&d) {
                Ok(m) => {
                    f.sent_app += m as u64;
                    add(&mut answer, b"ok ");
                    add(&mut answer, &text(m as u64));
                }
                Err(_) => add(&mut answer, b"err state"),
            }
        } else if op == b"recv" {
            let mut buf: Vec<u8> = Vec::new();
            buf.resize(num(&w[2]) as usize, 0);
            match f.sock.recv_slice(&mut buf) {
                Ok(m) => {
                    add(&mut answer, b"ok ");
                    add(&mut answer, &text(m as u64));
                    add(&mut answer, b" ");
                    add(&mut answer, &hexed(&buf[..m]));
                }
                Err(RecvError::Finished) => add(&mut answer, b"err finished"),
                Err(RecvError::RecvInvalidState) => add(&mut answer, b"err state"),
            }
        } else if op == b"close" {
            f.sock.close();
            add(&mut answer, b".");
        } else if op == b"abort" {
            f.sock.abort();
            add(&mut answer, b".");
        } else if op == b"inject" {
            pending.push(unhex(&w[2]));
            add(&mut answer, b".");
        } else if op == b"poll" {
            f.now = num(&w[2]);
            let mut out: Vec<Vec<u8>> = Vec::new();
            for p in &pending {
                f.ingress(p, &mut out);
            }
            pending = Vec::new();
            f.egress(&mut out);
            if out.is_empty() {
                add(&mut answer, b".");
            }
            let mut first = true;
            for p in &out {
                if !first {
                    add(&mut answer, b" ");
                }
                first = false;
                add(&mut answer, &hexed(p));
            }
        }
        let want = &lines[i + 1][2..];
        let want_s = &lines[i + 2][..];
        let got_s = f.status();
        if answer.as_slice() != want || got_s.as_slice() != want_s {
            failed += 1;
            if !failed_case {
                failed_case = true;
                println!("case {} step: {}", cases, String::from_utf8_lossy(lines[i]));
                println!("  wanted {}", String::from_utf8_lossy(want));
                println!("  got    {}", String::from_utf8_lossy(&answer));
                println!("  wanted {}", String::from_utf8_lossy(want_s));
                println!("  got    {}", String::from_utf8_lossy(&got_s));
            }
        }
        i += 3;
    }
    println!("{} cases, {} steps", cases, steps);
    println!("{} steps passed, {} failed", steps - failed, failed);
}
