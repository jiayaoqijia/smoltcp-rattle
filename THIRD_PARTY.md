# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crate `smoltcp`

Copyright the smoltcp contributors, under the [Zero-Clause BSD](licenses/smoltcp/LICENSE-0BSD.txt) license.

| Files | Follow |
|:--|:--|
| `smoltcp/src/lib.rt` | The names of version 0.14.0's representations of the `wire` module and of their fields, which checks each parser makes and in what order, and what each emitter writes. The code is new, and the API differs |
| `storage/src/lib.rt` | The ring buffer and the assembler of `storage`: their fields, and what each operation does, in the same order |
| `tcp/src/lib.rt` | The TCP socket of `socket::tcp`: its fields, states, timers, round-trip estimate, and what each function does with each segment and call, in the crate's order |
| `packet/src/lib.rt`, `udp/src/lib.rt`, `icmp/src/lib.rt` | The packet buffer of `storage`, and the UDP and ICMP sockets of `socket` |
| `iface/src/lib.rt` | What the crate's `Interface` does for IPv4 on one device: its neighbour cache, routes, random generator, and the order in which it takes in and sends packets |
| `*/specs/Lib.antt` | The same, as definitions |

The code is new in every file. `tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it. No copy of
it is in this repository.

## The RFCs

The formats and sockets follow RFC 791 (IPv4), RFC 8200 (IPv6), RFC 768 (UDP), RFC 792 (ICMP), RFC 826 (ARP),
RFC 9293 (TCP), RFC 7323 and RFC 2018 (TCP options), RFC 1122 and RFC 6298 (keep-alives and the retransmission timer)
and RFC 1071 (the checksum), of the IETF, and IEEE 802.3 for Ethernet II. No text of them is copied here, beyond the
names of fields and states.
