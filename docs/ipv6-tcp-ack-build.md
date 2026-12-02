# Bounded native IPv6 TCP pure ACK serialization (HOLD)

Parent: exact HeptaKernel #401 9d182e529b9f6a2f86494cdf101a674ba4e24395.
The new native translation unit prepends two functions and retains the entire
parent body byte for byte. All four files are additive.

Three stable, exclusively caller-owned disjoint buffers: exactly 48-byte
read-only request, mutable output of at least 60 bytes, and the unchanged
receive FIFO snapshot (12-byte header plus up to 65535 bytes capacity).
Request fields in network byte order: local and remote IPv6 addresses at
0 and 16, source and destination ports at 32 and 34, SND.UNA/SND.NXT at
36 and 40, negotiated receive scale at 44, zero reserved bytes at 45..47.

Before any store, native HIA checks all lengths, nonzero nonmulticast
addresses, nonzero ports, scale 0..14, reserved zeros, modular flight
length strictly below half the sequence space, and widened free+used
equal to physical snapshot capacity. Rejection returns UINT32_MAX without
writing. Success writes exactly 60 bytes: IPv6 base header with payload
length 20, next header TCP, hop limit 64; supplied endpoints, SND.NXT,
RCV.NXT, ACK-only with data offset 5, zero urgent pointer and advertised
window floor(free / 2^scale). The complete one's-complement pseudo-header
checksum includes the 32 address bytes, length, protocol and TCP header.
A valid computed checksum of zero is preserved. Output suffix, request,
and entire FIFO snapshot are unchanged.

This is serialization from a trusted established-flow snapshot, not a
complete RFC 9293/7323 window-advertisement algorithm: no previous right
edge, SWS avoidance, negotiation, congestion control, output routing,
address ownership, retransmission, I/O or concurrent publication.

Locked compiler 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Two native runs agree: 2187 accepted, 2216 refused, 38 actual guard-page
probes, 9 independently compiled mutants detected. Every accepted packet
passes a distinct native IPv6 TCP ingress parser and an independent
whole-packet checksum oracle. Actual append/dequeue transitions across
receive sequence wrap yield ACK/window (fffffffe,4), (3,1), (3,3).
Computed-zero checksum control, maximum 65535-byte FIFO, zero window,
invalid scale, half-range flight, malformed endpoints, truncated or
oversized shapes, and unchanged buffers are checked. Two empty-PATH ELF
objects and both JSON reports agree byte for byte.

Source/object/text SHA256:
213a2371096929e26a11944df3e363fa8eb24485e8b1b1585952570d217c26fe /
d8ba0f424e707b16b43c0a0bd579dae288723a304b03de7cdf533cbf05e74df2 /
801280ef9fd58303c9d6be8fbe76d39b1fa004d81a1fb6a1e5d63bd31b4f0a37.

Independent exact-candidate workflow and raw artifact comparison remain
required. All original 17 HOLD gates, 422 syscall obligations, production
locks, timing budgets and historical failures remain unchanged.
