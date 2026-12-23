# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Each function of the sockets gives the result and the new state that its definition says, for every input.** The
definitions are in the `specs/Lib.antt` of `tcp`, `udp`, `icmp`, `packet` and `storage`, and they follow
`smoltcp` 0.14.0 function by function. Each contract is an equation, so it leaves no case open: every segment the peer
can send, every call the program can make, at every time.

**Every change of state that the peer or the clock causes is an arc of RFC 9293's diagram.** `process-step`,
`dispatch-step` and `close-step` in [`tcp/lemmas/Transitions.antt`](tcp/lemmas/Transitions.antt) say that the state
after `process`, `dispatch` or `close` is the state before it, the end of an arc of the diagram from it, CLOSED after a
reset, or LISTEN from SYN-RECEIVED after a reset, as section 3.10.7.4 asks. `abort` goes to CLOSED. `listen` and
`connect` start a connection from CLOSED, or from TIME-WAIT as the crate's do, which the diagram doesn't draw.

**The bytes go where TCP says.** [`tcp/lemmas/Bytes.antt`](tcp/lemmas/Bytes.antt) proves these of the definitions:

- `recv-bytes`: `recv_slice` copies the front of the readable bytes, removes just those, and moves the next expected
  sequence number past them. `recv-refused`: it takes nothing when it may not receive.
- `send-bytes`: `send_slice` appends to the send queue the front of what it was given, as much as there is room for,
  and changes no sequence number.
- `dispatch-bytes`: the payload of each segment that `dispatch` gives is the queue's bytes from the place of its
  sequence number, also when it sends them again, or the one byte of a keep-alive.
- `process-grows`: `process` only appends to the readable bytes. `admit-window`: the part of a segment that it takes
  lies inside the window that it advertised, and is the part at the sequence numbers that come next.
  `take_data-lands`: each byte taken goes to the place of its sequence number in the buffer.

**The interface's addresses, routes and neighbour cache do what their definitions say**: `netmask`, `contains`,
`cidr_broadcast`, `plain_unicast`, `in_network`, `has_addr`, `is_broadcast`, `source`, `route`, `find`, `lookup`,
`oldest`, `fill` and `refresh`, in [`iface/src/lib.rt`](iface/src/lib.rt).

**Every parser of the formats gives the result that its definition says, for every packet, and every emitter writes
the bytes that its definition says**, leaving a buffer that is too short as it was. The checksum is the one's
complement sum of RFC 1071. It adds 32 bytes at a time into vector lanes and folds once, and
[`smoltcp/proofs/Checksum.antt`](smoltcp/proofs/Checksum.antt) proves that this equals the word-by-word sum.

**The functions of the sockets and the formats never panic, and always end.** Each is `#[total]`.

**Every program that Bazel builds here has no undefined behaviour, whatever comes in.** Those are the ones in
`example`, `tests/vector_test`, `tests/tcp_test`, `tests/iface_test` and `bench`. None reads or writes out of bounds,
or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate here has `unsafe` code, calls foreign code, sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What the proofs about bytes assume

- **The rings are well formed.** The lemmas take `fits r`: the read position and the length are within the storage.
  Every ring that the code makes meets it, since it is part of the ring's own invariant.
- **Numbers have their sizes on the wire.** Sequence numbers are below 2 ^ 32, and `admit-window` takes a payload and
  a window below 2 ^ 31, which RFC 7323 keeps windows within.
- **One call at a time.** Each lemma is about one call. That the bytes `recv` gives over a whole connection are the
  peer's stream follows from them step by step, and isn't stated as one theorem over a run.
- **After a FIN**, the next expected sequence number counts the FIN too, as RFC 9293 says.
- **A keep-alive** carries one byte of no meaning, at the sequence number before the next one to send.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Do the definitions say what the crate says? | They were written from its code, and 5,000 scripts through the TCP socket agree with it, step by step |
| Does `Interface::poll` do what the crate's does? | No contract. It has no undefined behaviour, and 5,000 scripts through the crate's `Interface` agree with it |
| Does the interface always end? | It draws random numbers until one is nonzero, as the crate does, so `Interface::new` isn't `#[total]` |
| Does a packet that an emitter writes parse back to the same representation? | Tested for every emitter, not proved |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions** in each `specs` folder.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check used Bazel's disk cache from earlier builds.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
