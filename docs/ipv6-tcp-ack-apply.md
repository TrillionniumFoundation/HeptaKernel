# Bounded IPv6 TCP pure ACK snapshot update (HOLD)

Parent: exact e3fbfb0803a31cb7409c9a2a549a67fa0dc1983b (#398). The
inherited HIA functions are retained byte-for-byte. This adds a native HIA
write path, not merely an admission view. Given stable, disjoint, exclusively
caller-owned packet/send/receive buffers, the entry requires the full inherited
IPv6 checksum, option shape, receive-window and ACK interval gates. It further
requires exactly ACK (0x10) and zero TCP payload. Send and receive snapshots
must each be exactly eight bytes. The send state is big-endian UNA followed
by NXT; the receive state is next sequence followed by window.

An advancing ACK writes the four big-endian UNA bytes after all reads and
checks; NXT, receive snapshot, packet, and surrounding bytes remain unchanged.
Duplicate ACK returns the inherited view without any store. Refusal returns
0xffffffff without any store. A second call on the actual updated state rejects
an old ACK outside the new interval and treats the same ACK as duplicate.
Half-space rejection and wraparound follow the parent interval, not a signed
comparison of absolute sequence numbers.

This is a scoped sequential state change, not a general TCP engine. Four byte
stores are not a multi-byte atomic publication. Exclusivity, disjointness,
packet lifetime and mapped writable state are caller obligations; overlapping
buffers, concurrent readers/writers, interrupt observation, connection
authority, replay across connections, TCP window update ordering, retransmit
queue retirement, congestion control, payload delivery, FIN/SYN/RST handling,
NIC/DMA, and real network I/O are not qualified. Do not promote this subject
to production or count the 17 Linux HOLD gates / 422 syscall obligations as
closed. No original deadline or historical failure is removed.

Local locked compiler: 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Two identical native runs: 259 advances, 97 duplicates, 14730 refusals, 8
separately compiled mutants detected, 20 protected-page probes (duplicate
and refusal send pages read-only), 32 shape checks, 2 replay checks.
Source/object/text SHA256:
e37a28e74428d4b0c42e83c920fcf89cb57ab013b47d6a88792354bfb6f6eeb6 /
a63b4da4b4fa5814d3c92e158347e988b155d01fbee142f34243f3d788bb49fb /
2c1d8500e76a38f7c5c3dd9bfab3f71ddd03ce0bb27cd318aae4a22a34451e76.

Parent independent push 46748275480 and PR 46748307474 original ZIPs
15542198079 and 15541492769 were downloaded and checked against API SHA256
dee1891caec674df504852f519f0492707442e6e6d5aa9ccf15149e6d01739d2 /
ce993a467b74ce852401bbc9fec2cdf6aac134509add0c44af40e7dfc07ccde5,
CRC, both reports, all eight inherited reports, source, object and text.
New candidate independent CI and raw artifact verification remain separate.
