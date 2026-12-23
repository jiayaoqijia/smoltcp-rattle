---
name: smoltcp-rattle
description: "Use smoltcp-rattle, smoltcp's TCP/IP stack for Rattle with proved sockets and wire formats. Use when Rattle code (.rt files) opens a TCP connection, sends UDP datagrams or pings over IPv4 through a network device; parses or writes the headers of Ethernet II, ARP, IPv4, IPv6, UDP, ICMPv4 echo or TCP; computes the Internet checksum; ports Rust code that uses `smoltcp`; or when a proof has to say what a socket or packet handler does with any input."
license: GPL-3.0-only
---

# smoltcp-rattle

A TCP/IP stack for one device and IPv4: the TCP, UDP and ICMP sockets of `smoltcp` 0.14.0, an `Interface` with ARP and
one gateway, a `Device` trait, and the parsers and emitters of seven headers. Every function of the sockets and the
formats has a contract that is an equation with a definition, so your own proofs can build on it. `Interface::poll` has
none: it is tested against the crate.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `smoltcp-rattle`. If there is none, clone `https://github.com/jiayaoqijia/smoltcp-rattle.git`
   beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "smoltcp_rattle")
   local_path_override(module_name = "smoltcp_rattle", path = "../smoltcp-rattle")
   ```

3. Add to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`, what it uses:
   `"@smoltcp_rattle//iface"` for the interface, `//tcp`, `//udp`, `//icmp` and `//packet` for the sockets, and
   `//smoltcp` for the formats.

[`example`](../../example) echoes over TCP, UDP and ping through a loopback device, and has a function with a contract
and its proof. Copy from it, since every build of the library checks it.

## Talk TCP

`tcp_echo` in [`example/src/main.rt`](../../example/src/main.rt) is the pattern, and every build compiles it:

1. Make a device: `Loopback::new(Medium::Ethernet)`, or a type of your own that implements `Device` (`medium`, `mtu`,
   `receive(now)`, `transmit(now)`, `send(frame)`).
2. `Interface::new(medium, hardware_addr, seed, now)`, then `add_ipv4_addr(address, prefix_len)` and, for other
   networks, `set_gateway(Some(router))`.
3. `SocketSet::new()`, and `add_tcp(tcp::Socket::new(rx, tx).unwrap())`, which gives a `Handle`. A server calls
   `listen(None, port)` on its socket first; a client calls `iface.connect(&mut sockets, index, remote, port,
   local_port)`.
4. In a loop, `iface.poll(now, &mut device, &mut sockets)`, then use `sockets.tcp[index]` as in the crate:
   `may_send`, `send_slice`, `can_recv`, `recv_slice`, `close`.

- **Times are microseconds** in a `u64`. Poll often, with a clock that doesn't go back.
- `SocketSet` keeps the sockets in the public vectors `tcp`, `udp` and `icmp`; index them with `Handle.index`, after
  checking the index against the length, since a proof has to know the bound.
- The interface answers ARP and echo requests by itself, and drops IPv4 fragments and packets over the MTU.

## Call the formats

```rattle
use smoltcp::{IpAddress, Ipv4Repr, TcpRepr, UdpRepr};

let (ip, at) = Ipv4Repr::parse(&packet)?;            // the header, and the offset of its payload
let (src, dst) = (IpAddress::Ipv4(ip.src_addr), IpAddress::Ipv4(ip.dst_addr));
let segment = &packet[at..at + ip.payload_len];
if ip.next_header == 6 {
    let (tcp, data) = TcpRepr::parse(src, dst, segment)?;   // checks the checksum, reads the options
}

// Writing: put the payload after the header first, then emit, which sums the whole buffer
let mut out = vec![0u8; 8 + 5];
UdpRepr { src_port: 49152, dst_port: 7 }.emit(&mut out, src, dst, 5)?;
```

- **Addresses are numbers**, the first byte on the wire highest: `u64` for Ethernet (48 bits), `u32` for IPv4, `u128`
  for IPv6. `IpAddress` is `Ipv4(u32)` or `Ipv6(u128)`.
- **Parsers give an offset**, not a payload slice. For IPv4 the payload is `payload_len` bytes from it; for UDP it ends
  at the header's length; for TCP and ICMPv4 it is the rest of the slice.
- **Emitters write the header at the start** of the buffer, and the checksum over the whole of it. A buffer that is too
  short is `Error::Exhausted`, and isn't changed. So is an Ethernet address above 48 bits, a TCP header of more than 60
  bytes, and a pseudo-header with two families.
- Missing: IPv6 in the interface, fragmentation, IGMP, ICMP errors that come in, congestion control, TCP timestamps,
  raw and DNS sockets, DHCP, and more than one device.

## Prove with it

`Rattle.smoltcp.specs` has the definitions. A proof sees a packet as `List ℕ` and each representation as the record of
the same name, with the same fields.

| After | The fact is |
|:--|:--|
| `data(&b)` | `result ≡ sum b.now` |
| `Ipv4Repr::parse(&p)` | `result ≡ parse_ipv4 p.now` |
| `UdpRepr::parse(src, dst, &p)` | `result ≡ parse_udp src dst p.now` |
| `TcpRepr::parse(src, dst, &p)` | `result ≡ parse_tcp src dst p.now` |
| `r.emit(&mut p)` (IPv4, IPv6, ICMPv4) | `(p.new, result) ≡ X_into p.old r.now`, with `X` the format |
| `r.emit(&mut p)` (Ethernet, ARP) | The same, unless an address is above 48 bits: then `refuse p.old` |
| `r.emit(&mut p, src, dst, n)` (UDP) | `(p.new, result) ≡ udp_into p.old r.now src dst n` |
| `r.emit(&mut p, src, dst)` (TCP) | `(p.new, result) ≡ tcp_into p.old r.now src dst` |

| `sock.process(now, iss, src, dst, &r, &p)` (TCP) | `(sock.new, result) ≡ process sock.old now iss src dst r.now p.now`, from `Rattle.tcp.specs` |
| `sock.recv_slice(&mut d)`, `send_slice(&d)`, `dispatch(..)` | The same, with `recv_slice`, `send_slice`, `dispatch` |

For TCP, `Rattle.tcp.specs.Lemmas.Bytes` and `.Transitions` have what the definitions mean, for any crate to import: `recv-bytes`, `send-bytes`,
`dispatch-bytes`, `process-grows`, `admit-window`, and `process-step` with the arcs of RFC 9293 in `rfc_step`. Cite
them rather than unfolding `process`, which is long, as `shut` in [`example`](../../example) cites `close-step`.

`X_into` is `(emit_X m r, Ok tt)` when the buffer is long enough, and `(m, Err Exhausted)` when it isn't, so a caller
that checked the length can rewrite with `emit_X`, as [`example/src/main.rt`](../../example/src/main.rt) does.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
