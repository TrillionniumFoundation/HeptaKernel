# Scoped native IPv6 TCP ingress view (HOLD)

The native HIA function admits a caller-owned stable IPv6 byte extent with an
unextended TCP next header. It checks capture and declared lengths, data offset
(5 through 15 words), and full Internet checksum over the IPv6 pseudo-header
and declared TCP segment, including odd final bytes. It returns the packed
payload offset and length, or the existing refusal sentinel. TCP wire checksum
zero is not treated as absent. Captured padding is not part of the checksum.
No packet, reply or state bytes are written.

Two independent local executions of the locked compiler on this candidate:
594 valid views, 4,717 refused views, eight distinct compiled mutants detected,
four actual guard-page probes including readonly input and inaccessible unused
output pointers. Empty-PATH objects and text match. The five inherited reports
are compared with the original #394 local and independently archived reports.
The workflow rebuilds the production-locked compiler and publishes raw
source/object/text and both reports; independent CI is not yet claimed.

This is structural and checksum admission only, not semantic TCP options,
connection state, sequence validation, reassembly, routing, socket API,
NIC/DMA or actual packet I/O. All 17 full-Linux gates and 422 syscall rows,
both main branches, production lock, original budgets and historical failures
remain unchanged.
