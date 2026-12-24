# Native immutable PCP cache and decay numeric proposals

Two independent copied-value HIA scalars lock original Linux
7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The first is the precise cache-slice threshold in
`zone_pcp_update_cacheinfo`; the second is the arithmetic
prefix of `decay_pcp_high`, deliberately terminating before
the original drain loop. The original C fixtures evaluate the
exact excerpts on private local fields. No actual CPU lookup,
PCP flag, page, drain, lock, kernel configuration or production
state is read or modified.

Cache ABI takes copied unsigned-int slice size (0..UINT32_MAX)
and nonnegative signed-int batch (<=floor(INT_MAX/3)).
The original x86-64 shift uses 4096-byte pages and the original
strict comparison: (slice>>12)>3*batch. Return 1 would set
PCPF_FREE_HIGH_BATCH, 0 would clear, UINT64_MAX for invalid
domain or undefined signed product. No actual flag changes.

Decay ABI takes mode (0 proposed high, 1 signed to_drain as
u32 bit pattern, 2 pre-drain todo, 3 validity), copied high,
high_min, count, batch (all nonnegative through INT_MAX),
and configured scale 0..6. If high<=high_min, original high
is unchanged and pre-drain todo is false. Otherwise original
batch<<scale must be representable as signed int, and proposed
high=max(count−scaled_batch, high−(high>>3), high_min).
The signed negative first candidate is never selected over
nonnegative alternatives; it is safe to represent it as zero
for this maximum only. Todo is true when the original decay
branch's new high remains above high_min. The original signed
count−new_high may be negative, and its exact u32 storage bits
are returned, not interpreted as an actual drain action.
The original while/drain loop is not run or modeled as an
executed operation. Undefined reached shift/domain is refused.

Reproduce:
```sh
python3 -I -S -B tests/linux_pcp_cache_decay_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-pcp-cache-decay-proposal-v1.json):
six complete original source blobs and nine exact excerpts.
Original cache and decay excerpts are executed under seven separately
compiled nonrecovering UBSan scale profiles; fixture suppresses the
original expression's signed/unsigned comparison warning without
changing the expression. Actual native gate24 admits one object,
two records, zero relocation. 56,004 actual HIA scalar calls,
3,407 original cache C calls per scale profile, 30,572 original
decay C calls, and 22,025 adapter refusals (15,308 reached
shift overflow and 6,717 domain). Twelve compiled admitted
semantic mutants detected and two invalid graph cases left
output canaries untouched. A true protected 16KiB host pthread
replays all 56,004 cases on a read-only corpus, with verified
4KiB reserve and two actual guard faults.
The unchanged conservative gate passes independently:
cache raw1000/7120, decay raw1704/9232 (capacity16384).
No actual kernel or IRQ caller/default/provider is qualified.
