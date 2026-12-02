# Scoped native IPv6 TCP SYN/SYN-ACK window-scale transcript (HOLD)

Exact parent #416 ee57bbb065aee741361db40bd43e4c53981a53cc.
The standalone HIA entry accepts a stable initiator SYN in the first buffer
and responder SYN-ACK in the second buffer (the ABI uses mutbuf for the
second argument, but the function has only read/trap effects). The third
buffer is unused. No buffer is mutated. Each packet must be unextended
IPv6/TCP, exactly captured, 60–100 bytes, with no TCP payload, valid
pseudo-header checksum and structurally valid options. This first bounded
transcript excludes ECN flags and low data-offset reserved bits. Endpoints
must be nonzero unicast, ports nonzero, and all 36 tuple bytes must reverse.
The SYN-ACK must acknowledge the initiating ISN + 1 modulo 2^32.

The two independent option walkers use the validated TCP option extent,
recognize NOP/EOL and skip complete other TLVs. Duplicate window-scale
options in either packet are refused. Per RFC 7323 window-scale offers
larger than 14 are interpreted as 14. A responder offering scale without
an initiating offer is refused; a missing responder offer disables scaling.
The return is 0 for disabled, 0x10000 | (initiator_scale << 8) |
responder_scale when both offers exist, and 0xffffffff for refusal.
A negotiated scale of zero is distinguishable from disabled. SYN and
SYN-ACK window fields themselves are not scaled.

The native code incorporates the existing verified structural/checksum
parser, with a separate typed read-only-by-effect variant for the responder.
The initial candidate was rejected (duplicate SSA identifiers); it is
retained in the isolated work directory. Per-block unique SSA names
resolve that rejection. Two matching local native reports: 3357 accepted
(2869 with both offers), 873 refused, 122 protected-page probes and eight
independently compiled mutants. Both empty-PATH objects agree; f0 is the
only export. All 36 reverse-tuple byte mismatches, ACK wrap, both scanner
duplicate/clamp mutations, and both checksum mutations are exercised.
The parent native outgoing-ACK frontier report also reproduces byte for byte.

Compiler: 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
44a2b09801c0e8757fc7311500a428ba2cc9378cbced093391e6fe7f41d8745f /
7adadec91767c53c880e0fbbd222346e79b8d97cfa8f604b4c8dac1b9801fc7a /
56f23d85104f243d7a571761098de38542988002aa38f3e8c39e47ea03e45c94.

This is scoped transcript validation, not a full TCP handshake, connection
incarnation, authenticated peer, immutable concurrent negotiation state,
socket, driver or NIC implementation. It does not yet bind the negotiated
directional scales to the actual send/receive state or ACK serializer.
Independent CI and original artifact verification for the new candidate
are pending. Every inherited source/test/workflow, original 17 HOLD gates,
422 syscall obligations, production lock, budgets and failures remain.
