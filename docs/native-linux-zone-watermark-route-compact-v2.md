# Independent compact typed watermark metadata route v2 (HOLD)

This independent candidate preserves the original route v1, same original
upstream source and predicate provider, exact three-root snapshot ABI and
all original effect boundaries. It separates immutable admission from path
routing, validates control fields using a bounded loop, reads the selected
watermark directly rather than retaining all watermark words, and uses a
single selected predicate call site for both valid routes. The original
gate24 actual typed graph contains two objects, three ABI records and two
relocations instead of three; exact existing provider, sealed linking and
type/semantic controls are preserved.

The reproducible tests/linux_zone_watermark_route_compact_v2_run.py
accepts original qualified Core/disjoint compilers, exact upstream files
and a new external output directory. The actual original graph is rerun
first, then the compact graph, exact C original caller with original C
predicate, exact C original caller with native predicate, and independent
model are checked. Both native routes directly compare all 32,398 cases,
32,258 original C consumer and C/native-predicate cases, 140 separate
adapter refusals and eight actual protected triple-root read-only guard
cases. All original route results and digest are unchanged. The original
three type refusals and five actual semantic mutants rerun and the same
three type refusals/five actual admitted semantic mutants pass detection
on the compact graph.

The [actual receipt](evidence/linux-zone-watermark-route-compact-v2-actual.json)
records original raw linked-graph stack 5,400 → independent compact
5,112 bytes; an earlier actual candidate measured 5,144 bytes.
The unchanged conservative three-context+4KiB bound is 19,456 bytes,
still above 16KiB (original 20,320). Thus **this is an isolated verified
behavior experiment with the stack/deployment gate still HOLD**.
It does not replace original route v1 or select a default graph.
No cond_accept_memory/deferred/reclaim/rmqueue, physical frame, live
flag publication, TLB, actual kernel caller/IRQ or production change
is executed or claimed.
