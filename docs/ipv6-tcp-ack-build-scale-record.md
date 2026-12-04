# Scoped native IPv6 TCP ACK negotiated-scale binding (HOLD)

Exact parent #418 6fcd23f221010cc5bc8b7e2f299f1a7bdb5ceb62.
The new standalone ACK serializer consumes the existing 73-byte software
send-state prefix without a caller-supplied scale byte. The third buffer
contains the legacy receive FIFO plus its independent 36-byte tuple footer,
followed by the 48-byte transcript-derived record from #418. Total
non-payload overhead is 96 bytes and capacity remains 0–65535.

It checks the FIFO tuple, the negotiation record's initialized marker,
enabled flag and both scale bounds. Disabled scaling requires two zero
scales. The record's canonical initiating-to-responding tuple must match
exactly one orientation of the request tuple. The initiating direction
selects the initiating receive scale; the reverse selects the responding
scale. A same-address/same-port tuple matching both orientations is refused
in this scoped interface rather than guessing the role. The original
frontier, endpoint, capacity, checksum and exact output requirements
remain. The request and third buffer are never modified.

The native #418 record initializer actually produces the record used in
both native serialization directions. For 32 free bytes, negotiated
initiator scale 2 and responder scale 3 give advertised windows 8 and 4;
the original caller-controlled serializer emits 32 with supplied scale 0.
The old 74-byte caller-scale request is refused by the new entry. All
36 record-tuple and all 36 FIFO-tuple byte mismatches are independently
exercised. 254 accepted, 1843 refused, 172 actual protected-page probes
and eight independently compiled mutants; two matching local reports and
two empty-PATH native objects agree. The initial record-tuple bypass
mutant removed the reverse branch and was rejected by the compiler.
The replacement uses a zero-length direct comparison while preserving
the reverse branch; it is compiled and detected by the independent
foreign-record test. The original failure is retained.

Compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
8f902504698ea6ac7ba439937007dc4eabfa8acfa8c928f8bc020a96201df9e6 /
d3e8f5c5eb9420f96818446435a08b848dc6bd77034c7ea927587210b56cf770 /
1b32b90e28df1de74eec144ca44e0a638ab765b1da36dd892fc5c14cfd958b5b.

This is a stable caller-owned disjoint-buffer composition. The record's
initial sequence fields are not authenticated against a live connection
incarnation; record storage and concatenation are caller-owned. The
existing append/dequeue contracts have not been changed to maintain this
new combined state format. No concurrent atomicity, full handshake,
socket or NIC transmission is claimed. Independent CI and artifact
custody pending. All inherited tests, original budgets, production
locks, 17 HOLD gates, 422 syscall obligations and historical failures
remain.
