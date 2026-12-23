<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">smoltcp-rattle</h1>

<p align="center">
  <strong>A TCP/IP stack for one device, with the TCP socket proved against the crate's own rules and RFC 9293's diagram</strong>
  <br />
  The Rust crate <a href="https://github.com/smoltcp-rs/smoltcp"><code>smoltcp</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>: its wire formats, its TCP, UDP and ICMP sockets, and an interface for IPv4
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20smoltcp%200.14.0-280k%20packets%2C%2010k%20scripts-blue" alt="tested against smoltcp 0.14.0: 280k packets, 10k scripts" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/smoltcp-rs/smoltcp"><img src="https://img.shields.io/badge/port%20of-smoltcp-dea584?logo=rust&amp;logoColor=white" alt="port of: smoltcp" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and
> nobody has audited this code for security. The interface may change without notice.

> [!IMPORTANT]
> **Proved:** the TCP socket, where each function's contract gives its result and the socket afterwards exactly, as a
> definition that follows `smoltcp` 0.14.0 step by step; that every change of state that `process`, `dispatch` and
> `close` make is an arc of RFC 9293's diagram, whatever the peer sends; that `recv` gives the peer's bytes once and
> in order, that what `send` queued is what goes out at its sequence numbers, also when it is sent again, and that
> `process` only appends to the readable bytes, from inside the window. Also the ring buffer and the assembler under
> it, the UDP and ICMP sockets with their packet buffers, the interface's addresses, routes and neighbour cache, the
> parsers and emitters of seven headers, and the checksum, which adds 32 bytes at a time in vector lanes.
> **Tested, not proved:** `Interface::poll`, which moves packets between the device and the sockets. It is proved to
> have no undefined behaviour, not to do what the crate does, and it agrees with the crate's `Interface` over 5,000
> random scripts. The TCP socket agrees with the crate's over 5,000 more, and the formats over 280,000 packets.
> **Missing:** IPv6 in the interface, IP fragments (a packet over the MTU is dropped, where the crate fragments it),
> IGMP, the ICMP error messages that come in, congestion control, TCP timestamps, raw and DNS sockets, DHCP, and more
> than one device. The [whole list](#what-is-missing) is below.
> **Limits:** 1.2 to 8 times slower than the crate, see [Benchmarks](#benchmarks). One program, one device, and one
> thread.

`smoltcp` is a TCP/IP stack for embedded systems and for programs that bring their own network, such as a unikernel or
a user-space VPN. This port has what a program needs to talk TCP, UDP and ping over IPv4 through one device: the
sockets, an `Interface` that answers ARP and routes through one gateway, and a `Device` trait to plug a network into.
This function, from [`example/src/main.rt`](example/src/main.rt), opens a connection over a loopback device and echoes
a greeting:

```rust
fn tcp_echo(iface: &mut Interface, device: &mut Loopback) -> Vec<u8> {
    let mut sockets = SocketSet::new();
    let mut server = tcp::Socket::new(vec![0u8; 1024], vec![0u8; 1024]).unwrap();
    server.listen(None, 7).unwrap();
    let server = sockets.add_tcp(server).index;
    let client = sockets.add_tcp(tcp::Socket::new(vec![0u8; 1024], vec![0u8; 1024]).unwrap()).index;
    iface.connect(&mut sockets, client, IpAddress::Ipv4(ME), 7, 49152).unwrap();

    let mut sent = false;
    let mut echoed: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 256];
    let mut now: u64 = 0;
    while now < 2_000_000 && echoed.len() < 13 {
        iface.poll(now, device, &mut sockets);
        if client >= sockets.tcp.len() || server >= sockets.tcp.len() {
            break;
        }
        if !sent && sockets.tcp[client].may_send() {
            sockets.tcp[client].send_slice(b"hello, world!").unwrap();
            sent = true;
        }
        if sockets.tcp[server].can_recv() {
            let n = sockets.tcp[server].recv_slice(&mut buf).unwrap();
            sockets.tcp[server].send_slice(&first(&buf, n)).unwrap();
        }
        if sockets.tcp[client].can_recv() {
            let n = sockets.tcp[client].recv_slice(&mut buf).unwrap();
            echoed.extend_from_slice(&first(&buf, n));
        }
        now = now + 10_000;
    }
    echoed
}
```

The handshake, the ARP request for its own address and the reply all go through the device as Ethernet frames. The
example then sends a UDP datagram and a ping the same way, and every build proves it free of undefined behaviour. It
prints:

```text
tcp: hello, world!
udp: datagram from port 7
icmp: request ident 1234, seq 1
icmp: reply ident 1234, seq 1
neighbours: 1
answer_ping: true
```

| Claim | Status |
|:--|:--|
| Each function of the TCP socket gives the result and the new socket that its definition gives, for every input | **Proved** |
| Every change of state that `process`, `dispatch` and `close` make is an arc of RFC 9293's diagram, a reset, or SYN-RECEIVED back to LISTEN | **Proved**, for any segment |
| `recv_slice` gives the front of the readable bytes, removes them, and moves the next expected sequence number past them | **Proved** |
| `send_slice` appends what it takes to the queue, and `dispatch` sends the queue's bytes at their sequence numbers, also when it sends them again | **Proved** |
| `process` only appends to the readable bytes, takes nothing outside the window it advertised, and puts each byte at the place of its sequence number | **Proved** |
| The ring buffer, the assembler, the packet buffer, and the UDP and ICMP sockets do what their definitions say | **Proved** |
| The interface's netmasks, routes, source addresses, broadcast addresses and neighbour cache | **Proved** |
| Each parser and emitter of the wire formats, and the checksum, as RFC 1071 defines it | **Proved** |
| No function of the sockets or the formats panics or runs forever | **Proved** (`#[total]`) |
| No program built here has undefined behaviour, whatever comes in | **Proved** |
| `Interface::poll` does what the crate's does | **Tested**: 5,000 scripts, 289,863 steps |
| The TCP socket does what the crate's does, through the crate's interface | **Tested**: 5,000 scripts, 275,595 steps |
| Each parse and each emit agree with the crate | **Tested**: 280,000 packets |
| Speed | **Measured**: 1.2 to 8 times slower than Rust, see [Benchmarks](#benchmarks) |

## Features

- **TCP**: the whole state machine of the crate's socket, with listen, connect, close and abort; retransmission with
  the crate's timer and round-trip estimate, fast retransmit on duplicate ACKs, zero-window probes, keep-alives,
  delayed ACKs, Nagle's algorithm, window scaling, the MSS option, and SACK blocks for the data that came out of order.
- **UDP** and **ICMP** sockets, over the crate's packet buffer, bound to a port or an echo identifier.
- **An interface** for one Ethernet or IP device: IPv4 addresses, one gateway, ARP with the crate's neighbour cache of
  8 entries and its timeouts, echo replies, port and protocol unreachable messages, a TCP reset for a closed port, and
  a `Device` trait with a loopback device.
- **The wire formats**: Ethernet II, ARP, IPv4, IPv6, UDP, ICMPv4 echo, and TCP with its options, each parsed and
  written, and the checksum of RFC 1071.
- No `unsafe`, no axioms, no dependencies but Rattle's standard library.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, Git, Rust with Cargo, and
[Bazelisk](https://bazel.build/install/bazelisk), installed as `bazel`. Rattle has no package manager and no binary
release, so the first lines build its compiler from source. That takes four to six hours, needs
[rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more. Then the lines below check every proof, run the example, and compare with the Rust crate, which Cargo
fetches.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository, beside it: every proof, then the example
git clone https://github.com/jiayaoqijia/smoltcp-rattle.git
cd smoltcp-rattle
bazel build //...
bazel-bin/example/example

# Packets parsed and written by the Rust crate, then here
mkdir -p build
cargo run --locked --release --manifest-path tests/oracle/Cargo.toml -- build/cases.txt
bazel-bin/tests/vector_test/vector_test build/cases.txt

# Scripts run through the crate's TCP socket and its interface, then here
cargo run --locked --release --manifest-path tests/oracle/Cargo.toml --bin tcp -- 5000 > build/tcp.txt
bazel-bin/tests/tcp_test/tcp_test build/tcp.txt
cargo run --locked --release --manifest-path tests/oracle/Cargo.toml --bin iface -- 5000 > build/iface.txt
bazel-bin/tests/iface_test/iface_test build/iface.txt

# The benchmark, here and with the Rust crate
bazel-bin/bench/bench
cargo run --locked --release --manifest-path bench/rust/Cargo.toml
```

The first build also checks the proofs of Rattle's standard library, which took about a quarter of an hour on 32 cores,
and then this repository's own. The files of cases come to about 190 MB.

### In your own project

Add this to your `MODULE.bazel`, with the real paths:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "smoltcp_rattle")
local_path_override(module_name = "smoltcp_rattle", path = "../smoltcp-rattle")
```

Then put what you use in a target's `deps`, beside `"@rattle//library/std"`: `"@smoltcp_rattle//iface"` for the
interface, with `//tcp`, `//udp`, `//icmp` and `//packet` for the sockets, and `//smoltcp` for the formats alone.

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. Each contract of a socket is an
equation with a definition in its `specs/Lib.antt`, which follows the crate's code function by function. This is the
contract of `process`, which takes one segment from the peer:

```rust
pub fn process(&mut self, now: u64, iss: u32, src: IpAddress, dst: IpAddress, repr: &TcpRepr, payload: &[u8])
    -> Option<Outgoing>
    ensures { (self.new, result) ≡ specs.process self.old now iss src dst repr.now payload.now }
```

A definition that follows the code can follow its mistakes, so the theorems in
[`tcp/lemmas`](tcp/lemmas), which other crates import as `Rattle.tcp.specs.Lemmas.Transitions` and `.Bytes`, say what
the definitions mean, in terms that don't depend on how the code is written. The
first is about states. `rfc_step a b` holds when the diagram of RFC 9293 has an arc from `a` to `b`, or when `b` is
CLOSED, after a reset or an abort, or when `a` is SYN-RECEIVED and `b` is LISTEN, which section 3.10.7.4 asks for:

```
pub process-step : (s : Sock) (now iss : ℕ) (src dst : IpAddress) (r : TcpRepr) (p : List ℕ)
  → rfc_step s.state (process s now iss src dst r p).0.state ≡ true
```

`dispatch-step` and `close-step` say the same of the other two functions that change the state. The others are about
bytes. `contents r` is the list of bytes that a ring buffer holds, from the front:

```
pub recv-bytes : (s : Sock) (d : List ℕ) → fits s.rx → recv_error s ≡ None
  → ((recv_slice s d).2 ≡ Ok (dequeue_slice s.rx d).2)
    × ((recv_slice s d).1 ≡ take (dequeue_slice s.rx d).2 (contents s.rx) ++ drop (dequeue_slice s.rx d).2 d)
    × (contents (recv_slice s d).0.rx ≡ drop (dequeue_slice s.rx d).2 (contents s.rx))
    × ((recv_slice s d).0.remote_seq_no ≡ seq_add s.remote_seq_no (dequeue_slice s.rx d).2)

pub dispatch-bytes : (s : Sock) (now ip_mtu : ℕ) (has can : Bool) (o : Outgoing) → fits s.tx
  → (dispatch s now ip_mtu has can).1 ≡ Some o → carries o s.local_seq_no (contents s.tx)
```

`carries` says that the payload is the queue's bytes from the place of its sequence number, or the one byte of a
keep-alive. With `send-bytes`, `process-grows`, `admit-window` and `take_data-lands` in
[`tcp/lemmas/Bytes.antt`](tcp/lemmas/Bytes.antt), these come to what a user of TCP relies on: the bytes that `recv`
gives are the peer's stream, at those sequence numbers, once and in order, and the bytes that the peer is sent are the
ones that were queued, at theirs.

```mermaid
flowchart LR
    src["<b>src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>specs</b><br/>the definitions"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>proofs</b><br/>invariants and lemmas"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Package | Contract of each public function |
|:--|:--|
| `smoltcp` | The formats: each parser's result and each emitter's bytes, as before. `data`, the checksum, adds 32 bytes at a time into vector lanes and folds once, and is proved equal to `specs.sum`, the word-by-word sum of RFC 1071 |
| `storage` | `RingBuffer` and `Assembler`: the result and the new buffer, as the crate's `RingBuffer<u8>` and its assembler of four holes |
| `tcp` | `Socket`: each of `new`, `listen`, `connect`, `close`, `abort`, `send_slice`, `recv_slice`, `peek_slice`, `accepts`, `process`, `dispatch`, `poll_at` and the accessors, and `rst_reply` |
| `packet` | `PacketBuffer`: `enqueue`, `peek` and `dequeue`, with the crate's padding at the end of the ring |
| `udp`, `icmp` | `Socket`: `bind`, `send_slice`, `recv_slice`, `accepts`, `process`, `peek_send`, `sent` and the accessors |
| `iface` | `netmask`, `contains`, `cidr_broadcast`, `plain_unicast`, `in_network`, `has_addr`, `is_broadcast`, `source`, `route`, `find`, `lookup`, `oldest`, `fill` and `refresh` |

The functions of `Interface` and `SocketSet` have no contract: they are proved to have no undefined behaviour, and
compared with the crate. Every program that Bazel builds here, which are the example, the tests and the benchmark, is
proved to have no undefined behaviour: no read or write out of bounds, whatever comes in, and no use of freed or
uninitialised memory. [SOUNDNESS.md](SOUNDNESS.md) says exactly what that covers, and what the proofs about bytes
assume.

### What the proofs rest on

- **The definitions** in each `specs` folder. They follow the crate's code, and where it and the RFCs differ they
  follow the crate. The proofs about states and bytes check them against what the RFC and a user expect.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs, **Rattle's front end**, the **machine model** of x86-64 and Linux, and **the
  build**: Rattle's executable, Bazel and its caches. [SOUNDNESS.md](SOUNDNESS.md) has the details.

## What it took

Lines, without comments and blank ones:

| Package | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `smoltcp` | 675 | 461 | 277 |
| `storage` | 409 | 249 | 584 |
| `tcp` | 1,886 | 1,074 | 888 |
| `packet` | 177 | 101 | 24 |
| `udp` | 268 | 125 | 16 |
| `icmp` | 217 | 100 | 39 |
| `iface` | 1,044 | 98 | 77 |
| **Total** | **4,676** | **2,208** | **1,905** |

The TCP socket went through because its code is many small functions, each the size of one helper of its definition:
`check_ack`, `admit`, `transition`, `take_ack`, `take_data`, `body`, `built` and forty more. The default tactic then
proves each one alone. Most proofs are lemmas about the definitions, by cases over the state and the control flag,
and the proofs about bytes rest on lemmas about the ring's contents with the index taken modulo the capacity. The
vector checksum needed a lemma that the fold of one's complement additions is the plain sum of the words, reduced once.

## Design

```mermaid
flowchart LR
    dev["<b>Device</b><br/>receive, send"] -- "frames in" --> poll
    subgraph iface ["Interface::poll"]
        poll["Ethernet and ARP<br/>IPv4, checksums"] --> route["to a socket by<br/>address and port"]
        egress["route, gateway<br/>neighbour cache"] --> poll
    end
    route --> tcp["<b>tcp::Socket</b><br/>process"]
    route --> udp["<b>udp, icmp</b><br/>process"]
    tcp -- "dispatch" --> egress
    udp -- "peek_send" --> egress
    poll -- "frames out" --> dev
    tcp --- ring["RingBuffer<br/>Assembler"]
    udp --- pkt["PacketBuffer"]
```

`poll` first takes every frame that the device has. An ARP request for one of its addresses gets a reply, and an ARP
reply fills the neighbour cache. An IPv4 packet is checked, then given to the first TCP or UDP socket that accepts it,
in the order in which they were added, or to every ICMP socket that does. An echo request gets its reply, and a
segment or datagram that no socket takes gets a TCP reset or a port unreachable message. Then `poll` asks each socket in turn for what it has to send, finds the next hop, by the cache or by an
ARP request that it rate-limits as the crate does, and gives the frame to the device. A socket whose next hop is
unknown waits a second before it asks again. The TCP socket's `process` is a chain of small steps, `check_ack`,
`admit`, `transition`, `take_ack` and `take_data`, each with a definition of its own, and `dispatch` is
`dispatch_prepare` and `dispatch_on`, so that the interface can find the next hop between the two.

## API

| Item | What it does |
|:--|:--|
| `Interface::new(medium, hardware_addr, seed, now)` | An interface, with the crate's random generator seeded from `seed`, or `None` for an address that isn't unicast |
| `iface.add_ipv4_addr(address, prefix_len)`, `set_gateway(Some(ip))` | Up to two addresses, and one default route |
| `iface.poll(now, &mut device, &mut sockets)` | Takes in every frame the device has, and sends what the sockets have; true if anything happened |
| `iface.connect(&mut sockets, k, remote, remote_port, local_port)` | Connects the `k`th TCP socket, with the source address and the initial sequence number the interface chooses |
| `Device`, `Loopback`, `Medium` | `medium`, `mtu`, `receive(now)`, `transmit(now)` and `send(frame)`; a device that gives back what it is sent |
| `SocketSet::new()`, `add_tcp`, `add_udp`, `add_icmp` | The sockets, in the public vectors `tcp`, `udp` and `icmp`, with a `Handle` for each |
| `tcp::Socket::new(rx, tx)` | A closed socket over two buffers of bytes, or `None` for one over 1 GiB |
| `listen`, `close`, `abort`, `send_slice`, `recv_slice`, `peek_slice`, `state`, `may_send`, `can_recv`, ... | As in the crate |
| `set_timeout`, `set_keep_alive`, `set_ack_delay`, `set_nagle_enabled`, `set_hop_limit` | As in the crate, with times in microseconds |
| `udp::Socket::new(rx, tx)`, `bind`, `send_slice(data, meta)`, `recv_slice` | As in the crate, over two `PacketBuffer`s |
| `icmp::Socket::new(rx, tx)`, `bind(Endpoint::Ident(id))`, `send_slice(data, addr)`, `recv_slice` | As in the crate, for ICMPv4; `icmp::message(&repr, data)` writes an echo message |
| `smoltcp::{data, combine, pseudo_header}`, `X::parse`, `x.emit` | The checksum and the formats, as in the formats' own README section below |

The lower layer of the TCP socket is public too, for programs that bring their own interface: `process(now, iss, src,
dst, &repr, payload)` takes a segment and gives the reply, `dispatch(now, ip_mtu, has_addr, can_emit)` gives the next
segment to send, and `poll_at(now, ip_mtu)` says when to call it.

### The wire formats

| Item | What it does |
|:--|:--|
| `data(&bytes)`, `combine(&sums)` | The checksum, without the final complement |
| `pseudo_header(src, dst, protocol, length)` | The pseudo-header's sum, or `None` for two families |
| `IpAddress` | `Ipv4(u32)` or `Ipv6(u128)`, the first byte on the wire highest |
| `EthernetRepr`, `ArpRepr`, `Ipv4Repr`, `Ipv6Repr`, `UdpRepr`, `Icmpv4Repr`, `TcpRepr`, `Control` | The headers, with the crate's names and fields |
| `X::parse(..)` | The representation, and for IP, UDP, ICMP and TCP the offset of the payload |
| `x.emit(&mut buffer, ..)` | Writes the header at the start of the buffer, and the checksum over the whole of it |
| `Error` | `Malformed`, or `Exhausted` for a buffer that is too short |

### What is missing

- IPv6 in the interface: neighbour discovery, ICMPv6, MLD and RPL. The sockets and formats take IPv6 addresses.
- IP fragmentation and reassembly. A fragment that comes in is dropped, and so is a packet to send that is longer than
  the device's MTU, which the crate would send in fragments.
- IGMP and multicast groups, and IPv4 options, which are skipped.
- ICMP error messages that come in, and ICMP sockets bound to a UDP or TCP port. The interface sends port and protocol
  unreachable messages, and answers echo requests.
- Congestion control and TCP timestamps, which the crate's default features leave out too.
- Raw and DNS sockets, DHCP, IEEE 802.15.4 and 6LoWPAN, and more than one device or interface.
- The `Packet` wrappers of the crate, which read and write each field of a buffer in place, and the `Display` text.

### How it differs

- Times are microseconds in a `u64`, where the crate has `Instant` and `Duration`.
- Sequence numbers are the 32 bits on the wire, not `TcpSeqNumber`, and the socket's lower layer takes the initial
  sequence number as an argument, where the crate draws it inside. `Interface` draws it from the same generator.
- Addresses are numbers, the first byte on the wire highest, and `TcpRepr` has no payload: a parser gives the offset
  of the payload, and an emitter takes a buffer whose payload is already in place after the header.
- The emitters give `Exhausted` for a buffer that is too short, a TCP header of more than 60 bytes, a payload too long
  for its length field, and addresses of two families for a pseudo-header. They don't change the buffer then.
- `set_hop_limit(Some(0))` gives `false` and changes nothing. The checksum capabilities are always on.

## Use it with an AI model

[`skills/smoltcp-rattle`](skills/smoltcp-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and what a proof can build on. In Claude Code:

```
/plugin marketplace add jiayaoqijia/smoltcp-rattle
/plugin install smoltcp-rattle@smoltcp-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/smoltcp-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Write a TCP server over a TAP device that echoes each line back, and prove that it sends exactly what it read.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

```
smoltcp/            the wire formats and the checksum: src, specs, proofs
storage/            the ring buffer and the assembler
tcp/                the TCP socket, and in tcp/lemmas the theorems about states and bytes
packet/             the packet buffer of the UDP and ICMP sockets
udp/, icmp/         the UDP and ICMP sockets
iface/              the interface, the Device trait and the loopback device
example/            the echo above
tests/oracle/       runs packets and scripts through smoltcp 0.14.0, and writes each with its answer
tests/*_test/       replay each here and compare
bench/              the benchmark, and bench/rust for the crate
evidence/           the planted bugs
```

## Tests

The [oracle](tests/oracle) runs the crate and writes what it does, and a test here does the same and compares.

- **Packets.** [`main.rs`](tests/oracle/src/main.rs) makes 40,000 cases of each format. Seven in ten parse a packet:
  one that the crate wrote from random fields, then changed at random bytes, cut short or made longer, and often given
  a fresh checksum so that the parser gets past it. The other three write a random representation into a buffer that
  is sometimes too short. The [vector test](tests/vector_test/src/main.rs) compares the representation and offset, or
  every byte of the buffer.
- **The TCP socket.** [`tcp.rs`](tests/oracle/src/bin/tcp.rs) runs scripts through one socket of the crate, behind the
  crate's own interface. A peer sends in order and out of order, repeats segments, damages them, and sends wrong
  numbers and flags, while the program listens, connects, sends, receives, closes and aborts, and changes the
  settings. The [TCP test](tests/tcp_test/src/main.rs) replays each step and compares the segments sent, every answer,
  the state, both queues and the time to poll at.
- **The interface.** [`iface.rs`](tests/oracle/src/bin/iface.rs) runs scripts through the crate's `Interface`, on
  Ethernet and on IP, with a TCP, a UDP and an ICMP socket and frames from a peer, a gateway and strangers, damaged,
  repeated and out of order, and a device that is sometimes full. The [interface test](tests/iface_test/src/main.rs)
  compares every frame sent, every answer and the sockets after each step.

On Linux, from a fresh clone:

```
280000 cases, 40480 of them refusals
280000 passed, 0 failed
5000 cases, 275595 steps
275595 steps passed, 0 failed
5000 cases, 289863 steps
289863 steps passed, 0 failed, in 0 cases
```

The scripts reach every state of the socket, retransmissions, SACK blocks, keep-alives and zero-window probes, ARP
requests and replies, the gateway, echo replies, unreachable messages and resets.
[`iface_coverage.py`](tests/oracle/iface_coverage.py) and [`coverage.py`](tests/oracle/coverage.py) count them.

### Planted bugs

A contract that is too weak can still be proved. So bugs were planted in the library, one at a time, and the build had
to refuse each with a goal of a contract left open. For the sockets, the interface and the vector checksum, 57 bugs were
planted and 56 refused. 48 of them count, in 44 functions: `listen`, `connect`, `close`, `send_slice` and `rst_reply` of
the TCP socket, and `admit`, `transition`, `take_data`, `in_window`, `next_ack`, `window_end`, `data_part`, `data_flag`,
`seq_to_transmit` and `effective_mss`, which `process` and `dispatch` call; the ring buffer and the assembler, the
packet buffer; both UDP and ICMP `bind`, UDP `accepts` and `process`, the interface's address, route and cache
functions; and the checksum's final fold and its word-by-word path. Four of them make a function always give an error.
Eight more were refused only at a loop invariant, so they aren't counted. The one bug that was accepted made
`write_unallocated` give up at an offset equal to the window, where the original writes nothing either: the two do the
same. [`evidence/controls-sockets.tsv`](evidence/controls-sockets.tsv) lists each change and the goal that stayed open.
For the wire formats, 36 bugs were planted, all refused, and 32 count, in 23 functions
([`evidence/controls.tsv`](evidence/controls.tsv)). Two harmless twins, which name a value before using it, were
accepted, and after each run the originals were built again with exit status 0.

## Benchmarks

Time per call, and the lower the better. `Rust` is `smoltcp` 0.14.0, compiled by rustc 1.97 with LTO. Rattle always
assumes a processor with AVX2, and the last column lets rustc assume it too.

| Operation | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| The checksum of 1460 bytes | 131 ns | 75 ns | **39 ns** |
| TCP parse, 1400 bytes of payload | 150 ns | 93 ns | **53 ns** |
| TCP emit, 1400 bytes of payload | 149 ns | 129 ns | **93 ns** |
| IPv4 emit and parse | 74 ns | 9.3 ns | **13 ns** |

These are the best of 25 runs, three times, on a shared cloud machine (Intel Xeon at 2.20 GHz) that was busy with other
work. The checksum here adds 32 bytes at a time into 32-bit lanes and folds once at the end, and its proof says that
this is the word-by-word sum. TCP parse and emit are mostly the checksum. `bazel-bin/bench/bench` and `cargo run
--release` in `bench/rust` run the two programs.

## FAQ

### Can I run a TCP connection with this?

Yes, over IPv4 and one device: the example does, over loopback. Write a `Device` for your network, such as a TAP
device, and call `poll` in a loop. Mind what is missing above.

### Is it ready for production?

No. See the warning at the top, and [SECURITY.md](SECURITY.md).

### Can I use it from Rust or C?

Not directly. Rattle builds Rattle programs. A Rust program can keep using `smoltcp`.

### Why is there no CI badge?

Checking the proofs needs a large Linux machine, so there is no CI. The quickstart is what a reviewer runs.

## Security

Please report security problems privately, as [SECURITY.md](SECURITY.md) says, and not in a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License and credits

GPL-3.0-only, see [LICENSE](LICENSE). The crate `smoltcp` is by its contributors, under the Zero-Clause BSD license.
[THIRD_PARTY.md](THIRD_PARTY.md) lists what this port follows from it, and the RFCs. Rattle is by Anthropic.
