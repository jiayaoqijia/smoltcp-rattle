// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Replays the file named on the command line, which tests/oracle wrote with the Rust crate, through this library, and
// compares each answer. The first lines of tests/oracle/src/main.rs say how to read it.

use smoltcp::{
    ArpRepr, Control, Error, EthernetRepr, Icmpv4Repr, IpAddress, Ipv4Repr, Ipv6Repr, TcpRepr, UdpRepr,
};

// The words of a line, split at spaces.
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

fn num(w: &[u8]) -> u128 {
    let mut v: u128 = 0;
    for &c in w {
        v = v * 10 + (c - b'0') as u128;
    }
    v
}

fn opt(w: &[u8]) -> Option<u128> {
    if w == b"-" { None } else { Some(num(w)) }
}

fn pair(w: &[u8]) -> Option<(u32, u32)> {
    if w == b"-" {
        return None;
    }
    let mut at = 0;
    while w[at] != b':' {
        at += 1;
    }
    Some((num(&w[..at]) as u32, num(&w[at + 1..]) as u32))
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

fn text(n: u128) -> Vec<u8> {
    let s = format!("{}", n);
    s.as_bytes().to_vec()
}

fn show_opt(o: Option<u128>) -> Vec<u8> {
    match o {
        None => b"-".to_vec(),
        Some(v) => text(v),
    }
}

fn show_pair(o: Option<(u32, u32)>) -> Vec<u8> {
    match o {
        None => b"-".to_vec(),
        Some((a, b)) => format!("{}:{}", a, b).as_bytes().to_vec(),
    }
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

fn join(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for p in parts {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(&p);
    }
    out
}

fn addrs(w: &[Vec<u8>]) -> (IpAddress, IpAddress) {
    let (family, src, dst) = (num(&w[2]), num(&w[3]), num(&w[4]));
    if family == 4 {
        (IpAddress::Ipv4(src as u32), IpAddress::Ipv4(dst as u32))
    } else if family == 6 {
        (IpAddress::Ipv6(src), IpAddress::Ipv6(dst))
    } else if family == 46 {
        (IpAddress::Ipv4(src as u32), IpAddress::Ipv6(dst))
    } else {
        (IpAddress::Ipv6(src), IpAddress::Ipv4(dst as u32))
    }
}

fn control_code(c: Control) -> u128 {
    match c {
        Control::None => 0,
        Control::Psh => 1,
        Control::Syn => 2,
        Control::Fin => 3,
        Control::Rst => 4,
    }
}

fn control_of(n: u128) -> Control {
    if n == 0 {
        Control::None
    } else if n == 1 {
        Control::Psh
    } else if n == 2 {
        Control::Syn
    } else if n == 3 {
        Control::Fin
    } else {
        Control::Rst
    }
}

// What this library answers for a case to parse, in the oracle's words: `E` for an error.
fn parse(w: &[Vec<u8>], b: &[u8]) -> Vec<u8> {
    let (src, dst) = addrs(w);
    let kind = w[1].as_slice();
    let answer: Result<Vec<Vec<u8>>, Error> = if kind == b"eth" {
        match EthernetRepr::parse(b) {
            Ok(r) => Ok(vec![text(r.src_addr as u128), text(r.dst_addr as u128), text(r.ethertype as u128), text(14)]),
            Err(e) => Err(e),
        }
    } else if kind == b"arp" {
        match ArpRepr::parse(b) {
            Ok(r) => Ok(vec![
                text(r.operation as u128),
                text(r.source_hardware_addr as u128),
                text(r.source_protocol_addr as u128),
                text(r.target_hardware_addr as u128),
                text(r.target_protocol_addr as u128),
                text(0),
            ]),
            Err(e) => Err(e),
        }
    } else if kind == b"ipv4" {
        match Ipv4Repr::parse(b) {
            Ok((r, at)) => Ok(vec![
                text(r.src_addr as u128),
                text(r.dst_addr as u128),
                text(r.next_header as u128),
                text(r.payload_len as u128),
                text(r.hop_limit as u128),
                text(at as u128),
            ]),
            Err(e) => Err(e),
        }
    } else if kind == b"ipv6" {
        match Ipv6Repr::parse(b) {
            Ok((r, at)) => Ok(vec![
                text(r.src_addr),
                text(r.dst_addr),
                text(r.next_header as u128),
                text(r.payload_len as u128),
                text(r.hop_limit as u128),
                text(at as u128),
            ]),
            Err(e) => Err(e),
        }
    } else if kind == b"udp" {
        match UdpRepr::parse(src, dst, b) {
            Ok((r, at)) => Ok(vec![text(r.src_port as u128), text(r.dst_port as u128), text(at as u128)]),
            Err(e) => Err(e),
        }
    } else if kind == b"icmp" {
        match Icmpv4Repr::parse(b) {
            Ok((r, at)) => {
                Ok(vec![text(r.request as u128), text(r.ident as u128), text(r.seq_no as u128), text(at as u128)])
            }
            Err(e) => Err(e),
        }
    } else {
        match TcpRepr::parse(src, dst, b) {
            Ok((r, at)) => Ok(vec![
                text(r.src_port as u128),
                text(r.dst_port as u128),
                text(control_code(r.control)),
                text(r.seq_number as u128),
                show_opt(match r.ack_number { None => None, Some(a) => Some(a as u128) }),
                text(r.window_len as u128),
                show_opt(match r.window_scale { None => None, Some(a) => Some(a as u128) }),
                show_opt(match r.max_seg_size { None => None, Some(a) => Some(a as u128) }),
                text(r.sack_permitted as u128),
                show_pair(r.sack_ranges[0]),
                show_pair(r.sack_ranges[1]),
                show_pair(r.sack_ranges[2]),
                show_pair(r.timestamp),
                text(at as u128),
            ]),
            Err(e) => Err(e),
        }
    };
    match answer {
        Err(_) => b"E".to_vec(),
        Ok(mut fields) => {
            let mut all = vec![b"O".to_vec()];
            all.append(&mut fields);
            join(all)
        }
    }
}

// What this library answers for a case to emit: `B` and the buffer, or `P` for a refusal.
fn emit(w: &[Vec<u8>]) -> Vec<u8> {
    let (src, dst) = addrs(w);
    let kind = w[1].as_slice();
    let f = &w[5..];
    let mut b = unhex(&w[w.len() - 1]);
    let done = if kind == b"eth" {
        EthernetRepr { src_addr: num(&f[0]) as u64, dst_addr: num(&f[1]) as u64, ethertype: num(&f[2]) as u16 }
            .emit(&mut b)
    } else if kind == b"arp" {
        ArpRepr {
            operation: num(&f[0]) as u16,
            source_hardware_addr: num(&f[1]) as u64,
            source_protocol_addr: num(&f[2]) as u32,
            target_hardware_addr: num(&f[3]) as u64,
            target_protocol_addr: num(&f[4]) as u32,
        }
        .emit(&mut b)
    } else if kind == b"ipv4" {
        Ipv4Repr {
            src_addr: num(&f[0]) as u32,
            dst_addr: num(&f[1]) as u32,
            next_header: num(&f[2]) as u8,
            payload_len: num(&f[3]) as usize,
            hop_limit: num(&f[4]) as u8,
        }
        .emit(&mut b)
    } else if kind == b"ipv6" {
        Ipv6Repr {
            src_addr: num(&f[0]),
            dst_addr: num(&f[1]),
            next_header: num(&f[2]) as u8,
            payload_len: num(&f[3]) as usize,
            hop_limit: num(&f[4]) as u8,
        }
        .emit(&mut b)
    } else if kind == b"udp" {
        UdpRepr { src_port: num(&f[0]) as u16, dst_port: num(&f[1]) as u16 }.emit(&mut b, src, dst, num(&f[2]) as usize)
    } else if kind == b"icmp" {
        Icmpv4Repr { request: num(&f[0]) == 1, ident: num(&f[1]) as u16, seq_no: num(&f[2]) as u16 }.emit(&mut b)
    } else {
        TcpRepr {
            src_port: num(&f[0]) as u16,
            dst_port: num(&f[1]) as u16,
            control: control_of(num(&f[2])),
            seq_number: num(&f[3]) as u32,
            ack_number: match opt(&f[4]) { None => None, Some(a) => Some(a as u32) },
            window_len: num(&f[5]) as u16,
            window_scale: match opt(&f[6]) { None => None, Some(a) => Some(a as u8) },
            max_seg_size: match opt(&f[7]) { None => None, Some(a) => Some(a as u16) },
            sack_permitted: num(&f[8]) == 1,
            sack_ranges: [pair(&f[9]), pair(&f[10]), pair(&f[11])],
            timestamp: pair(&f[12]),
        }
        .emit(&mut b, src, dst)
    };
    match done {
        Ok(()) => join(vec![b"B".to_vec(), hexed(&b)]),
        Err(_) => b"P".to_vec(),
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("the file that tests/oracle wrote");
    let data = std::fs::read(path).expect("readable cases");
    let lines: Vec<&[u8]> = data.split(|&c| c == b'\n').filter(|l| !l.is_empty()).collect();
    let (mut cases, mut failed, mut refused) = (0u64, 0u64, 0u64);
    let mut i = 0;
    while i + 1 < lines.len() {
        let w = words(lines[i]);
        let want = lines[i + 1];
        i += 2;
        cases += 1;
        let got = if w[0].as_slice() == b"p" { parse(&w, &unhex(&w[5])) } else { emit(&w) };
        // Where the crate gives no packet, and for messages that this library doesn't support, a refusal is right.
        let want_refusal = want == b"E" || want == b"X" || want == b"P";
        let ok = if want_refusal { got.as_slice() == b"E" || got.as_slice() == b"P" } else { got.as_slice() == want };
        if want_refusal {
            refused += 1;
        }
        if !ok {
            failed += 1;
            if failed <= 10 {
                println!("case {}: {}", cases, String::from_utf8_lossy(lines[i - 2]));
                println!("  wanted {}", String::from_utf8_lossy(want));
                println!("  got    {}", String::from_utf8_lossy(&got));
            }
        }
    }
    println!("{} cases, {} of them refusals", cases, refused);
    println!("{} passed, {} failed", cases - failed, failed);
    if failed > 0 {
        std::process::exit(1);
    }
}
