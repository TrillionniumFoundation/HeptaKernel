# Bounded native IPv6 TCP payload serialization (HOLD)

Parent #402 exact 8b657aa04b7049a5c54b674913e17fb622912d56. Four
additive files. The entire parent translation unit body is unchanged and
is included after the new native entry.

Three stable, disjoint, exclusively owned buffers. Read-only request:
the same first 48 bytes as the pure ACK builder, plus big-endian u32
already-scaled peer window at 48, maximum segment payload at 52, and
1..65515 payload bytes beginning at 56. Mutable output has capacity
at least 60+payload bytes. Third buffer is the unchanged receive FIFO
snapshot with the same 12-byte header and capacity invariant as #402.

Before writing any byte, native HIA verifies complete lengths, endpoints,
ports, reserved bytes, receive scale, FIFO counters, modular outstanding
flight < 2^31, peer window <= 65535<<14, maximum segment payload <= 65515,
and widened flight+payload <= peer window and payload <= MSS. It refuses
without writing on any failure. Success writes exactly 60+payload bytes,
including an IPv6 base header, ACK flag, SND.NXT, RCV.NXT, advertised
receive window, data, and full TCP pseudo-header checksum (odd final byte
is high-order, valid zero checksum preserved). Output suffix and input
buffers remain unchanged.

This is a serializer for a stable established-connection snapshot, not
actual transmission, a congestion-window/pacing implementation, path MTU
discovery, retransmission, socket I/O, NIC/DMA, or an atomic reservation.
No SND.NXT change is inferred from successful serialization. A future
send commit requires authoritative ownership and actual enqueue outcome.

Locked compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Two identical local runs: 132 accepted, 1820 refused, 34 actual guard-page
probes, 10 distinct compiled mutants detected. Every accepted wire packet
passes separate native ingress and an independent checksum oracle. Native
peer append across sequence wrap consumes five bytes and moves RCV.NXT
from fffffffe to 3. Maximum 65515 payload bytes, exact output size, peer
window/MSS exhaustion, modular bounds, invalid shape, and unchanged
inputs/suffix tested. Valid checksum zero preserved. Parent report matches
original CI ZIP byte-for-byte; both parent ZIP SHA256/CRC and 18
non-commit entries independently match. Two empty-PATH ELF objects match.

Source/object/text SHA256:
37fd45b2bd93345067979b746e28ea633f3390c1067798968faca76354867725 /
443ed8110b84c1a048be0735592b0fd87b3680a8627096f4f94db2024e39376e /
86b64666e266604d1a20cdb8d2dbcd2d208b91cfe7ea85b773847e1408bd0cd0.

All 17 original HOLD gates, 422 syscall obligations, production locks,
historical failures and 3s/5s/60s budgets remain unchanged. New independent
CI and raw artifact verification remain mandatory.
