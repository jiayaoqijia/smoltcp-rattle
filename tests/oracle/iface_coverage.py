# Counts what a file of interface cases covers: the frames the interface sent, by kind, the calls that gave data,
# and the TCP states that the two sockets were in. `python3 -I iface_coverage.py CASES`.
import collections
import sys

lines = open(sys.argv[1]).read().split("\n")
sent = collections.Counter()
states = collections.Counter()
calls = collections.Counter()
for i, line in enumerate(lines):
    if line.startswith("case "):
        medium = line.split()[2]
    if line.startswith("> poll"):
        for f in lines[i + 1][2:].split():
            if f == ".":
                continue
            b = bytes.fromhex(f)
            kind = b"\x08\x00"
            if medium == "ethernet":
                kind, b = b[12:14], b[14:]
            if kind == b"\x08\x06":
                sent["arp operation %d" % b[7]] += 1
            elif b[9] == 1:
                sent["icmp type %d code %d" % (b[20], b[21])] += 1
            elif b[9] == 6:
                hl = (b[32] >> 4) * 4
                sent["tcp flags %02x%s" % (b[33], " with data" if len(b) > 20 + hl else "")] += 1
            elif b[9] == 17:
                sent["udp"] += 1
    if line.startswith("s "):
        w = line.split()
        states["listener " + w[1]] += 1
        states["client " + w[2]] += 1
    if line.startswith("= ok ") and lines[i - 1].split()[1] in ("trecv", "urecv", "irecv"):
        calls[lines[i - 1].split()[1] + " gave data"] += 1
for c in (sent, calls, states):
    for k, v in sorted(c.items()):
        print("%8d  %s" % (v, k))
