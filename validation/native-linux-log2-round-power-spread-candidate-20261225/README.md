Exact old LP64 ordinary numeric power-of-two rounding baseline.
Original 82312 historical rows and digest, exact C original header and
qualified FLS object, two old forward/reverse ordinary links, original
strict stack and actual 16KiB+4KiB guard. C defined input only: up 49381
and down 82311 rows, original zero/overflow refusal domains excluded.
ABBA/BAAB same typed caller, equal checksum, 67426304 timed calls;
old HIA/C up 33.54–34.40, down 25.94–26.86. No production claim.
Reproduce cost.py ROOT. No source or original locks changed.

## Independent single structural alternate
For nonzero word x, successive x |= x >> k for k=1,2,4,8,16,32
fills exactly all bits below its highest set bit; induction doubles
the covered distance at each step and never creates higher bits.
If that highest position is j, smear(x)=2^(j+1)-1 modulo u64.
Thus ceil2(n)=smear(n-1)+1 for 1<=n<=2^63 (including n=1,
smear(0)=0); floor2(n)=smear(n)-(smear(n)>>1) for nonzero n,
including bit63. Original refusal branches and source of the other
seven exports unchanged. Same entire .hia.abi record bytes and two
actual PLT32 FLS imports remain; exact shared FLS source/object retained.
Neither optimized entry calls FLS anymore.

Two cold independent original full test processes, each replays
82312 rows, all nine original module exports, original C O0/O2/UBSan,
1867 compile-time literals, three original UBSan shift-domain
controls and three existing compiled mutation controls, exact
transcript and all nonidentity fields equal historical receipt.
New compiled shift32->31 counterexample floor2(2^63) returns
2^63-1 instead of 2^63. Both cold reports byte-identical.

Original and candidate two-object graphs, both orders, all 14
exports original conservative stack passes; changed up 14872->7624,
down 12424->7432. Actual 16KiB+4KiB both guard faults and full original
82312 rows per changed entry on all four graphs, including original
refusal domains, 658496 guarded native calls. C guards defined only
and all three C profiles; no original undefined value invocation in
timed or ordinary checks. Original separate UBSan controls preserved.

Same caller and exact defined corpus ABBA/BAAB, 134852608 timed calls;
new/old up .13055–.15008, down .20533–.22727 (4.40–7.66x faster).
New/C up 4.3267–5.0991; down 4.9963–7.4029, so C-speed HOLD remains.
No production selection, no edits to old v23 or shared source.
No further tuning. Reproduce author.py ORIGINAL_SOURCE, replay.py
ROOT REPORT (twice), cost.py ROOT CANDIDATE_PATH, mutant.py ROOT.
