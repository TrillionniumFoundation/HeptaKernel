# Scoped native IPv6 TCP receive data tuple and delivery frontier (HOLD)

The new native HIA entry extends the sequential in-order receive FIFO
operation to the same 73-byte minimum connection state prefix used by
the pure ACK tuple gate. It retains the parent's exact checksum and
option parsing, ACK/PSH+ACK-only admission, nonempty payload, exact
RCV.NXT, capacity and preserved unused bytes. All 36 reversed address
and port bytes must match before either mutable buffer is written.
The modular SND.UNA -> delivery frontier -> reservation cursor
ordering is checked in the lower half-space before publication.
Only the SND.UNA word at offset 36 and the receive FIFO may change.
The two mutable buffers and immutable packet must remain disjoint and
exclusively owned; this is not an atomic multi-buffer commit.

The previous native append accepts both a checksum-correct foreign
tuple (the original ABI carries no tuple) and an ACK for reserved but
not software-delivered bytes. The new ABI rejects both without writing
either state. The oracle covers every wire and stored tuple byte,
half-space and wrap cases, malformed input, guard pages, receive
capacity, two consecutive actual native appends and old-segment replay.
Six independently compiled mutants are caught. Two repeated local
runs with the unchanged locked compiler agree: 352 ACK advances,
187 duplicate-ACK appends, 6972 refusals, 88 protected-page probes.
An initial compiler refusal from duplicate SSA names ts/tr/tv was
retained in the isolated build directory and repaired by renaming
those three block arguments; no test or budget was relaxed.

Exact parent #411 99acfa667a6c9f1a9cb080c1515ce4db20077d3f:
push 46891031953 and PR 46891071487 completed successfully. Original
artifacts 15609391835 and 15607779805 were downloaded, checked against
API SHA256 and ZIP CRC; all 47 entries except commit.txt match and
tuple-first.json matches the local expanded report. Parent regression
is inherited in the additive workflow; all source/test blobs retained.

Compiler 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
95de278561fea9cdcf8f9a1a2c7e32e408c5446b128e1c85f7bb11812bc38584 /
7eb83cc21c45506bd2cd0212b26308c7a7015c1468c4689d7ce16a94847aeffc /
55a835d4d58217dcbef4b922ac994775c6501e07bf6cfca27aa92739637891fb.

The software frontier does not prove NIC transmission or peer
authentication. Concurrent publication, receive-state incarnation
authority, retransmission, timers, real device ingress/egress and
Linux socket ABI remain open. Original 17 HOLD gates, 422 syscall
obligations, historical failures, production locks and budgets are
unchanged. Candidate independent CI and artifact verification remain
separate from local execution.
