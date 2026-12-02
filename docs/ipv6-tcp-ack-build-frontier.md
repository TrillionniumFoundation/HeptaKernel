# Scoped outgoing IPv6 TCP ACK delivery frontier (HOLD)

Exact parent #415 368662bfea85e7579ed5b2923ea2961abd2ac492.
The new standalone HIA export consumes a 74-byte read-only snapshot:
the first 73 bytes of the existing send state, followed by the local receive
window scale. The receive FIFO retains the independent 36-byte tuple footer.
Unlike the previous serializer, which accepted a separate caller supplied
SND.NXT, this one uses the software-delivered frontier at byte 69 as the
outgoing pure ACK sequence. It refuses reserved spans at or beyond the
serial-number half-space and frontiers outside the interval from SND.UNA
to reserved SND.NXT, including wrap. It preserves the tuple, address, port,
scale, FIFO extent, capacity, checksum and output-size requirements. The
other send-state fields are read-only and not authority-validated by this export.
The request has a new format; old request reserved bytes are not repurposed.

A real native producer reserves two packets across sequence wrap, and
the existing native consumer delivers them in order. The new serializer
emits sequence 0xfffffffe, 3, 6 across the three resulting states rather
than advertising reservation cursor 6 before delivery. The prior serializer
actually emits 6 on that distinct caller-supplied request, as permitted by
its existing contract. Two identical local reports: 567 accepted, 1443
refused, 90 protected-page probes, four compiled mutation controls.
The initial half-space mutant referenced an SSA value before its definition
and was rejected by the compiler; the failed test and error remain in
the isolated work directory, and the replacement mutant admits exactly
the forbidden half-space boundary. All original tests, sources, budgets
and the pinned compiler remain unchanged.

This is a stable caller-owned disjoint-buffer snapshot, not an authenticated
live connection incarnation, a concurrent transaction, NIC delivery or
Linux socket semantics. The supplied local window scale still requires
negotiated state binding. No original full Linux gate or syscall obligation
is removed. Independent candidate CI and original artifact custody pending.
