# Bounded native IPv6 TCP pre-handoff cancellation (HOLD)

Parent #404 exact 7d559ff8be9f5baaf05585f8414bee1e20220891.
The entire parent translation unit body is unchanged.

The same stable, disjoint, exclusively caller-owned wire, 52-byte
reservation state and single-slot buffer as the parent are required.
Cancellation is legal only before any device handoff or externally visible
send. That fact is a caller obligation; this routine does not establish
device authority or authenticate an external completion.

Before any write, native HIA checks the inherited checksum and exact
packet shape, endpoint tuple, bounded buffer extent, exact occupied length,
and all occupied packet bytes against the supplied immutable wire. It
requires reserved NXT == wire sequence + payload length modulo 2^32 and
the entire outstanding interval from UNA through that end to be strictly
less than 2^31. This rejects an ACK that crosses into the reserved tail.
A window/MSS shrink after staging does not prevent cancellation.

Success restores the reserved cursor to the packet's first sequence and
sets the occupied length to zero, leaving payload bytes and every other
state byte intact. Failure leaves both buffers unchanged. A repeated
cancellation on the empty slot is refused; an actual re-enqueue is tested.
An identical subsequent reservation can have identical bytes, so this
layout does not prevent cross-generation ABA or confer lifetime authority.
These are sequential byte stores, not a multiword atomic transaction.

Local native tests, twice identical: 367 accepted, 1638 refused, 40
protected-page probes, 10 separately compiled mutants detected. Actual
serialize/enqueue/cancel/re-enqueue, exact maximum payload, sequence wrap,
ACK crossing, window shrink, short capacity, occupied length, late byte
mismatch and malformed matching slot controls. Empty-PATH objects identical.
Initial test was strengthened to independently reject matched corrupt
checksum and a bypassed half-space guard; earlier test/report retained.

Locked compiler SHA256:
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text:
8b22797479c899bdfc836ebbeb87545429293dbcad852e22e132a1bda39c2d6e /
5d143afedfb25a4173742d8259876a8805a6c14950ef9a6159781d7cb9b22f09 /
b37cd58f653d9816d14e2b05d66ba80de4bfc56ba53e442c57f427c7247ae16e.

Parent original push/PR runs 46802803758 / 46802823267, original ZIPs
15567727557 / 15568111551 verified SHA256
3176413deadb6f5023a4c92163b3a048e9db1494b94a40911bb7b7ea9d9bf3c1 /
cbd17953bea99c8ccde0aaa5d16fa0e38b1905e449096b63d0112a8290184277,
CRC, 21 entries (only commit.txt differs), source/object/text, repeated
objects and parent report equal to local. New candidate independent CI
and original artifact verification pending.

No driver submission or completion, actual NIC I/O, TCP congestion
control, retransmission lifecycle or general socket ABI is established.
All original 17 HOLD gates, 422 syscall obligations, historical failures,
production locks and original 3s/5s/60s budgets remain unchanged.
