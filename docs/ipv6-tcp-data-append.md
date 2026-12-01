# Bounded IPv6 TCP in-order receive append (HOLD)

Parent: exact e937009ba02ef2a10f5f7c3ef155848719c46640 (#399).
The parent HIA source is retained byte-for-byte in the new translation
unit after the two new functions. The original entry points and tests remain
unchanged. This new entry implements payload copying and send/receive snapshot
updates in compiled HIA rather than just accepting a packet view.

The exclusive caller-owned buffers are: immutable IPv6 wire bytes, an
eight-byte big-endian send snapshot (UNA, NXT), and a mutable receive
buffer (RCV.NXT, free bytes, used bytes, followed by capacity bytes).
Capacity is bounded at 65535, and the two counters must sum to capacity
in widened arithmetic. Only ACK or PSH+ACK with nonempty payload and an
exact in-order sequence number is admitted. The inherited IPv6 TCP
checksum and option shape are validated; the ACK is inside the modular
closed send interval with flight length below half the sequence space.
The complete payload must fit before any store. On success, the data is
appended at the used offset, existing prefix and unused suffix are
preserved, RCV.NXT advances modulo 2^32, free decreases and used increases.
An advancing ACK updates UNA; duplicate ACK does not write the send buffer.
Rejected packets do not write either buffer. The packed payload view is
returned, or 0xffffffff for refusal. The test feeds the actual result back
through a second append across wraparound and checks old-segment rejection
and capacity exhaustion.

This is an explicitly sequential, disjoint, stable and exclusively owned
buffer contract. It is not TCP socket delivery, a concurrent atomic
publication, or a memory ownership authority. Buffer aliasing, interrupted
multi-byte stores, persistent ring allocation/dequeue, ACK emission,
window-update ordering, retransmission, congestion control, FIN/SYN/RST,
connection demultiplexing, NIC/DMA and actual network I/O remain open.
No original Linux acceptance obligation, historical failure, production
lock or budget is changed; all 17 gates and 422 obligations remain HOLD.

Two local native runs agree: 543 accepted, 5820 refused, 27 real
protected-page probes, nine independently compiled mutants detected, 18
additional shape controls and four sequential replay/capacity checks.
Two empty-PATH compilations and the actual inherited pure ACK test agree
byte-for-byte with their respective expected results.

Local compiler SHA256:
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
e5150b93d7d59e424446fcce1f1c5ec4ddea0aea79f06f12dee90fcabb0db40c /
62812c043c4526b8164b981a4ce86e3296d9197582d061a937d844339649a669 /
6d4509c7ab431770bbb533b6da06a7cf9aadcbbf4493a119c875b6deb08bb21f.

Parent push/PR raw ZIPs 15540784778 and 15543570070 were downloaded
and matched API SHA256
2bf7df04edddb893d349e8638cbc27671990cf18629f53e96917b1c1ab1198c7 /
1115c5fe397d9152cbccc7e2561afea930d8e2fd570d9d2baa42b11fa13d3108,
CRC and report/native object/text digests. New independent CI and ZIP
verification are separate acceptance requirements.
