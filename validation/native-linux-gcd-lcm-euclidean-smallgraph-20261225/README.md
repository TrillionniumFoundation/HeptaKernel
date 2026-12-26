# Independent 4-object ordinary GCD/LCM consumer graph
Exact v23 source-lock indices 9,10,23,29:
- typed32 GCD/LCM compact candidate, object606d2ba1...
- original fallback GCD, object037e5373... (only substitution)
- original linked LCM, objectd599bde...
- original math64 divisor provider, object2e6fe779...
The three unchanged objects are read from two independently built
archives and verified against the original lock; caller source and
object bytes and 7 actual PLT32 relocations remain exact.
No original caller imports binary GCD. To actually measure a consumer,
the independently verified Euclidean 2-export source (cf60e9a...) is
mechanically renamed to the two fallback GCD ABI names, including
the one internal call. No arithmetic change. Actual entire .hia.abi
bytes match the old fallback provider; no new external relocation.
This is a standalone alternate provider for this four-object graph,
not a change to either old v23 or the prior binary candidate.

Old and alternate actual links from independent object roots, forward
and reverse. Both 15-export graphs pass original conservative stack
decoder; highest old 15880, highest alternate 14824 (<16384).
Actual 36 external ordinary C guard processes (608748 calls, both
guard faults and 16KiB stack + 4KiB reserve each). Original 36584 wide
LCM pairs + 14145 typed32 pairs, exact historical transcripts, LP64
original C O0/O2/UBSan and actual i386 original C 4716-row subset
O0/O2; wrong expectation fails. Lower32 original C LP64 not-zero is
not substituted for true i386 semantics. Three missing provider link
failures; compiled same-ABI wrong GCD makes LCM(12,18)=216 not 36.
Unsigned width truncation, overflow and zero fallback semantics preserved.

Same actual consumer code, caller signatures and unchanged other
objects, full historical inputs, equal checksum, independent process
ABBA/BAAB blocks. 12,986,624 timed calls across six LCM callers.
All measured new/old pairs improved: 0.1551–0.4858 (2.06–6.45x),
including the slower observed final typed not-zero block. No timings
for actual kernel or production; no general speed claim. Both previous
graphs, failed/HOLD gates and production selection remain unchanged.
Reproduce python run.py ROOT with exact archived v23 objects and
source-lock. Only explicit anonymous numerical input pairs.
