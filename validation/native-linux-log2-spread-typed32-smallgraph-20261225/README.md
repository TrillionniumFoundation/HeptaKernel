# Ordinary three-object typed32 caller closure of the qualified LP64 spread candidate
The original typed32 caller belonged to the historical 8-object numerical
qualification. Here its exact 3-object dependency closure is evaluated
independently: v23 lock indices 25 (typed32 compact obj188ee394...),
28 (LP64 log2 obj505a0123... -> exact 7634826... alternate obj19566e18...),
91 (shared FLS obj940d6703...). Prior source and object pins verified
in both independent cold archives. The two unchanged objects, all
7 actual PLT32 sites, original ABI records and 19 exports unchanged.
No new algorithm, compiler alteration or production substitution.

Old and new actual link orders both pass original strict decoder on all
19 exports. Max old14872/new14728; typed32 floor 14728->9736.
76 actual guarded external C processes; all 19 exports on four graph
links, 3,250,712 calls zero mismatches, real 16KiB+4KiB stack and both
guard faults per process. Exact prior 82312 LP64 corpus digest,
12315 original typed32 rows (full historical 13-field digest is retained,
but only log2 projections are called), and fixed original FLS supplied
word corpus. Typed32 original exact header standalone true i386 C
replay O0/O2 12315 and 560 literal asserts; no original C undefined
rounding called. Initial negative-control harness expected generic
exit1, which was incorrect for this isolated log2 caller's explicitly
coded down mismatch exit4; corrected only the expected status to
exact 4, positive O0/O2 and wrong input expectations unchanged.
Separate missing-log2 and missing-FLS link refusals; actual same-ABI
bad LP64 provider detected by the unchanged typed32 floor caller.

ABBA/BAAB full original typed32 corpus including native refusal
sentinels, same actual typed caller, equal checksum, 25221120 timed
calls. Changed typed32 floor new/old 0.2406–0.2850 (3.51–4.16x).
Unchanged typed32 ceil comparison control 1.0217–1.0926; retain this
negative timing observation, no improvement asserted. No C cost
claim for this graph (prior LP64 C comparison already separately
qualified). No actual kernel, address, device, privileged or system
state. Prior v23 sources/graphs and all previous HOLD unchanged.
Reproduce run.py ROOT and mutant.py ROOT.
