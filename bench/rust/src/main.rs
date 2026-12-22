// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The benchmark, with the Rust crate: the checksum of a full Ethernet payload, and TCP and IPv4 headers parsed and
// written. ../src/main.rs does the same with this port.

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::*;
use std::hint::black_box;
use std::time::Instant;

const RUNS: usize = 25;
const CALLS: usize = 20000;

fn report(name: &str, best: u64) {
    let hundredths = best * 100 / CALLS as u64;
    println!("{:<32} {:>8}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

fn time(mut f: impl FnMut() -> u64) -> u64 {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        let mut sink = 0u64;
        for _ in 0..CALLS {
            sink = sink.wrapping_add(f());
        }
        black_box(sink);
        let ns = start.elapsed().as_nanos() as u64;
        if ns < best {
            best = ns;
        }
    }
    best
}

fn main() {
    let caps = ChecksumCapabilities::default();
    let bytes: Vec<u8> = (0..1460usize).map(|i| (i * 7 + 3) as u8).collect();
    let (src, dst) = (IpAddress::v4(10, 0, 0, 1), IpAddress::v4(10, 0, 0, 2));
    let payload = bytes[..1400].to_vec();
    let repr = TcpRepr {
        src_port: 49152,
        dst_port: 443,
        control: TcpControl::Psh,
        seq_number: TcpSeqNumber(0x1234_5678),
        ack_number: Some(TcpSeqNumber(0x9abc_def0u32 as i32)),
        window_len: 64240,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [Some((100, 200)), None, None],
        timestamp: Some(TcpTimestampRepr::new(1, 2)),
        payload: &payload,
    };
    let mut segment = vec![0u8; repr.buffer_len()];
    repr.emit(&mut TcpPacket::new_unchecked(&mut segment[..]), &src, &dst, &caps);
    let ip = Ipv4Repr {
        src_addr: Ipv4Address::new(10, 0, 0, 1),
        dst_addr: Ipv4Address::new(10, 0, 0, 2),
        next_header: IpProtocol::Tcp,
        payload_len: 1440,
        hop_limit: 64,
    };
    let mut header = vec![0u8; 1460];

    report("checksum of 1460 bytes", time(|| checksum::data(black_box(&bytes)) as u64));
    report("TCP parse, 1400 bytes", time(|| {
        let p = TcpPacket::new_checked(black_box(&segment[..])).unwrap();
        match TcpRepr::parse(&p, &src, &dst, &caps) {
            Ok(r) => r.window_len as u64 + p.header_len() as u64,
            Err(_) => panic!("the segment must parse"),
        }
    }));
    report("TCP emit, 1400 bytes", time(|| {
        repr.emit(&mut TcpPacket::new_unchecked(&mut segment[..]), &src, &dst, &caps);
        segment[16] as u64
    }));
    report("IPv4 emit and parse", time(|| {
        ip.emit(&mut Ipv4Packet::new_unchecked(&mut header[..]), &caps);
        let p = Ipv4Packet::new_checked(black_box(&header[..])).unwrap();
        match Ipv4Repr::parse(&p, &caps) {
            Ok(r) => r.payload_len as u64,
            Err(_) => panic!("the header must parse"),
        }
    }));
}
