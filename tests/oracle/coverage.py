# Counts what the packets of a case file from `tcp` reach: flags, options, retransmissions, keep-alives, probes.
import sys
from collections import Counter

c = Counter()
for line in open(sys.argv[1]):
    if line.startswith("case"):
        sent = set()
    if not line.startswith("= 45"):
        continue
    for h in line[2:].split():
        b = bytes.fromhex(h)
        t = b[20:]
        hl = (t[12] >> 4) * 4
        flags = t[13]
        seq = int.from_bytes(t[4:8], "big")
        n = len(t) - hl
        c["syn" if flags & 2 else "rst" if flags & 4 else "fin" if flags & 1 else "data" if n else "ack"] += 1
        if (seq, n, flags) in sent and n:
            c["data again"] += 1
        sent.add((seq, n, flags))
        if n == 1 and t[hl] == 0 and not flags & 3:
            c["one byte (keep-alive or probe)"] += 1
        opts = t[20:hl]
        i = 0
        while i < len(opts) and opts[i] != 0:
            if opts[i] == 1:
                i += 1
                continue
            c["option %d" % opts[i]] += 1
            i += max(opts[i + 1], 2)
for k, v in sorted(c.items()):
    print(f"{v:8} {k}")
