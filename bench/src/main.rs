// Copyright 2026 The smoltcp-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The benchmark: the checksum of a full Ethernet payload, and TCP and IPv4 headers parsed and written. bench/rust does
// the same with the Rust crate.

use smoltcp::{data, Control, IpAddress, Ipv4Repr, TcpRepr};
use std::hint::black_box;
use std::time::Instant;

const RUNS: usize = 25;
const CALLS: usize = 20000;

fn report(name: &str, best: u64) {
    let hundredths = best * 100 / CALLS as u64;
    println!("{:<32} {:>8}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

fn main() {
    let mut bytes = vec![0u8; 1460];
    for i in 0..bytes.len() {
        bytes[i] = (i * 7 + 3) as u8;
    }
    let (src, dst) = (IpAddress::Ipv4(0x0a000001), IpAddress::Ipv4(0x0a000002));
    let repr = TcpRepr {
        src_port: 49152,
        dst_port: 443,
        control: Control::Psh,
        seq_number: 0x1234_5678,
        ack_number: Some(0x9abc_def0),
        window_len: 64240,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [Some((100, 200)), None, None],
        timestamp: Some((1, 2)),
    };
    let hl = repr.header_len();
    let mut segment = vec![0u8; hl + 1400];
    for i in 0..1400 {
        segment[hl + i] = bytes[i];
    }
    repr.emit(&mut segment, src, dst).unwrap();
    let ip = Ipv4Repr { src_addr: 0x0a000001, dst_addr: 0x0a000002, next_header: 6, payload_len: 1440, hop_limit: 64 };
    let mut header = vec![0u8; 1460];

    let mut best = [u64::MAX; 4];
    let mut sink = 0u64;
    for _ in 0..RUNS {
        let start = Instant::now();
        for _ in 0..CALLS {
            sink = sink.wrapping_add(data(black_box(&bytes)) as u64);
        }
        best[0] = best[0].min(start.elapsed().as_nanos() as u64);

        let start = Instant::now();
        for _ in 0..CALLS {
            match TcpRepr::parse(src, dst, black_box(&segment)) {
                Ok((r, at)) => sink = sink.wrapping_add(r.window_len as u64 + at as u64),
                Err(_) => panic!("the segment must parse"),
            }
        }
        best[1] = best[1].min(start.elapsed().as_nanos() as u64);

        let start = Instant::now();
        for _ in 0..CALLS {
            let _ = repr.emit(&mut segment, src, dst);
            sink = sink.wrapping_add(segment[16] as u64);
        }
        best[2] = best[2].min(start.elapsed().as_nanos() as u64);

        let start = Instant::now();
        for _ in 0..CALLS {
            let _ = ip.emit(&mut header);
            match Ipv4Repr::parse(black_box(&header)) {
                Ok((r, _)) => sink = sink.wrapping_add(r.payload_len as u64),
                Err(_) => panic!("the header must parse"),
            }
        }
        best[3] = best[3].min(start.elapsed().as_nanos() as u64);
    }
    black_box(sink);
    report("checksum of 1460 bytes", best[0]);
    report("TCP parse, 1400 bytes", best[1]);
    report("TCP emit, 1400 bytes", best[2]);
    report("IPv4 emit and parse", best[3]);
}
