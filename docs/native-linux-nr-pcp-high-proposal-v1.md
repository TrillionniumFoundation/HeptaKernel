# Native immutable PCP high-threshold feedback proposal

The independent HIA candidate implements original Linux
`nr_pcp_high` from commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, using a copied
metadata snapshot of runtime PCP feedback. This is distinct from
zone batch/high initialization and does not read or change live PCP,
zone flags, reclaim, allocation, or production state. The original
C function runs only on disposable private fields including copied
flags, using original signed arithmetic and exact original
`free_count` short representation. Seven separately compiled
profiles use the actual Kconfig scale range 0–6 (default 5).
The original clamp/min/max expressions use equivalent evaluation-once
signed-int locals in the isolated fixture.

Input is exactly 88 bytes (11 little-endian u64 words): mode (0
original threshold return, 1 proposed new PCP high, 2 validity),
old high, high_min, high_max, batch, free_count's unsigned 16-bit
storage pattern, count, free_high flag, reclaim-active flag,
below-high flag, and Kconfig scale. High/min/max/batch/count are
nonnegative signed-int domain, min<=max, flags 0/1, free_count
bits 0..65535 map to the original signed short. Invalid domain
or overflowing reached-branch signed shifts/sum returns
UINT64_MAX. This adapter does not execute undefined C behavior.
A zero clamped high returns first regardless of later flags or
batch sizes. The subsequent precedence is original free_high,
reclaim-active, fixed min=max, below-high, then grow/keep.
Overflow refusal is branch-specific: the free-high scale shift,
the reclaim branch's batch*4 shift, and a positive free_count+
batch growth sum are checked only if reached. Subtraction and
signed comparisons use exact positive/negative-domain equivalent
operations; the original returned threshold and new high are
separate outputs. The independent Python model retains original
signed semantics and these exact branch-specific admission rules.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_high_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-nr-pcp-high-proposal-v1.json):
four full original source files, eight exact excerpts including
original PCP fields, zone flags and Kconfig. The native gate24
admitted one object, one ABI record and zero relocations.
100,948 native calls matched independent wide Python and 65,742
actual original C calls across seven compiled scale profiles.
Each original C build enabled undefined-behavior sanitization with
nonrecovering checks. The 35,206 adapter-only refusals comprise
23,223 free-shift overflow, 11,829 reclaim-shift overflow,
126 growth sum overflow, 23 invalid domain and five invalid shape.
Thirty-four actual protected mappings passed; thirteen separately
compiled admitted semantic mutants were detected and two invalid
graph cases preserved output canaries. A protected 16KiB host
pthread replayed all 100,948 cases, verifying a 4KiB caller reserve
and two actual guard faults.

Native stack raw 5304/conservative 20032 exceeds the unchanged
16384-byte gate and is **HOLD** for deployment, despite the
isolated host-thread evidence. No actual kernel/IRQ caller or
production deployment is qualified.
