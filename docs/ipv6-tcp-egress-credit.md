# Scoped native IPv6 TCP software-delivery credit (HOLD)

Exact parent d9e258f2325f865a061299fbe8e722f73bc94bae (#423).
The prior software-delivery frontier accepted a queued segment even when
a genuine subsequent native ACK advertised zero sender credit. Admission
when staging or transferring is not sufficient at the later delivery
boundary. The old frontier also trusted the already-queued tuple.

The new native subject keeps the 133-byte ACK-credit snapshot prefix
and places output at byte 133. Before any delivery write, after the
inherited ticket, queue, extent and serial-frontier checks, it requires
the mirrored window words at offsets 44 and 129 to agree and be bounded,
the queued payload to fit the bounded MSS, the delivered-but-unacknowledged
distance plus this segment to fit the current window, and all 36 queued
tuple bytes to equal the state tuple. The check intentionally does not
charge a later pending reservation against this segment's delivery credit.
Refusal leaves the entire snapshot and both queue slots unchanged.
Success preserves the negotiation and window publication fields and
advances the existing delivery frontier and generation.

Actual native regression: stage and transfer a five-byte segment,
stage a second three-byte segment, accept a real zero-window ACK via
#423, and show the earlier native frontier still consumes the first
segment while the new native operation refuses without mutation. Four
bytes remain insufficient; five allow the first segment, even with
eight reserved bytes. A genuine ACK advances UNA to the first segment's
end and advertises three bytes; the actual existing producer transfers
the second segment and the new native consumer advances to its end.
Additional controls include serial wrap, all 36 independent tuple byte
changes, malformed state/queue/extent, mirrored credit and MSS, maximum
65515-byte payload, and five separately compiled mutations.

Locked local native runs: 44 admitted, 249 refused, 34 protected-page
probes, five mutations detected. Independent repeated reports and two
empty-PATH objects match. The initial r1 test erroneously allocated two
bytes beyond the old maximum output capacity; it failed and was retained
outside the candidate. The corrected allocation preserves the existing
capacity limit and the actual maximum payload test. The original
frontier and ACK-credit subjects/tests remain unchanged and passed locally.

The operation still uses exclusive, disjoint, stable software snapshots.
Producer integration uses explicitly copied prefixes; there is no common
concurrent connection authority, checksum revalidation of queue storage,
live NIC/DMA, retransmission, congestion control or zero-window probe
implementation. All 17 HOLD gates, 422 syscall obligations, production
toolchain pin, historical failures and original 3s/5s/60s budgets remain.
Independent CI and raw artifact verification remain required.
