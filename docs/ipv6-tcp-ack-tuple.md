# Scoped native TCP reverse-tuple ACK binding (HOLD)

The additive HIA entry retains the parent checksum, option, receive-window,
pure-ACK and delivery-frontier checks. Before publication it compares the
incoming destination IPv6 address and port with the stored local address
and port, and the incoming source with the stored remote address and port.
All 36 tuple bytes must match. The stored tuple is the first 36 bytes of
the 73-byte state prefix; SND.UNA remains at byte 36 and the delivery
frontier at byte 69. Only SND.UNA may change. Buffers remain caller-owned,
exclusive and disjoint.

The parent native object accepts a checksum-correct cross-tuple ACK;
the new native object rejects it without changing state. The independent
oracle covers every wire and state tuple byte, both directions, 1200
random half-space cases and their tuple-mismatch partners, valid options,
guard pages and an actual two-packet producer/consumer lifecycle over
sequence wrap. Locked-compiler repeat reports contain 586
advances, 310 duplicates, 12203 refusals,
92 guard probes and 5 compiled
mutation controls. Two empty-PATH objects and the report hashes agree.

Parent PR #410 exact f8b0f800601adf93bc3bf80a2e644c445dafaeaa:
push 46871879202 and PR 46871915645 raw ZIPs independently matched their
published SHA256 and CRC; all 41 files matched except commit.txt (push
head versus PR merge commit). All inherited source and tests are retained.
The new workflow repeats the parent regression and adds the new subject.

Tuple equality is not peer authentication, connection incarnation
authority, NIC completion or concurrent transaction safety. Retransmission,
timers, data-plane/device integration and Linux socket ABI remain open.
No full Linux gate or syscall obligation is removed, and no production
lock or original budget is altered.
