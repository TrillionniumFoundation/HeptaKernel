# Independent constant-presence count-array specialization
Original 3-object ordinary numerical graph retained. The prior count
provider is called twice with a compile-time known present=1. Its
exact selected arithmetic is unsigned u32 high-low+1, widened to u64,
so substitute just that arithmetic in each of the two original blocks.
Those two calls otherwise repeat the provider argument, presence and
empty checks. The initial n>2 refusal, n=0, first-zero/single,
second-zero, signed i32 widening, range check and result order remain
unchanged. The old scalar count and its other consumers remain in the
graph unchanged. This is a fusion, not a claim that the original
import relation remains unchanged. The exact original count-array
export ABI record is byte-identical; 9 exports unchanged, old 11
records/5 PLT32 -> alternate 10 records/3 PLT32.

Two cold object roots and forward/reverse old/new real graph links.
The two unchanged objects match historical identities, the candidate
object matches both cold builds. Nine exports each pass the exact old
conservative formula. Whole graph max 11944 -> 10744; actual count
array raw 2608 ->1648, conservative 11944 ->9064. Eight actual 16KiB
+4KiB guard processes with both guard faults, 226756 calls, exact
historical scalar33150 + array23539 rows/digests. Three original C
O0/O2/UBSan compare only defined domains. Array 21636 defined, 12
adapter refusals, 1891 original reached signed UB remain uncalled on
C and explicitly rejected on all native arms. One actual compiled
wrong constant witness and missing existing scalar division provider
are rejected by the relevant numeric/link checks. Original KUnit
replay all nine profiles on the new graph, same 28 API calls /
69 assertions / exact transcript / wrong-expectation failure.

Same original count-array C-defined rows and same prior benchmark
caller, independent ABBA/BAAB processes, 128 loops, equal checksum.
44,310,528 timed calls; new/old 0.5080 and 0.6232 (1.60–1.97x),
new/C O2 2.6436 and 2.7200 still slower. No additional tuning.
No substitution into previous graphs or production, no change to
whole-Linux HOLD; only anonymous numerical inputs.
Reproduce: author.py ORIGINAL_SOURCE, run.py ROOT, kunit_replay.py
ROOT REPORT. Existing source locks, corpus helper and baseline
benchmark exact. No actual hardware, device, configuration, or kernel.
