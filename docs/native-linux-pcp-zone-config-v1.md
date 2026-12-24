# Native immutable PCP configuration proposal

Source lock: Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The original
`zone_batchsize` and `zone_highsize` are evaluated on immutable value
snapshots. The original `zone_set_pageset_high_and_batch` calculation
prefix chooses the manual versus automatic minimum/maximum. No
zone/PCP field, CPU topology, online CPU or pageset is read live or
written. The caller stops before the comparison/update portion of the
original function. There is no actual hotplug, allocator, or default
provider change.

The fixed x86-64 page-size scope is 4096 bytes. The original batch
uses min(managed>>12,256KiB/PAGE_SIZE), returns 1 when at most 1,
and otherwise rounds down (batch+batch/2) to a power of two then
subtracts one. NOMMU returns 1. For MMU high, low+boost is unsigned
u64 and wraps exactly; a nonzero high fraction divides managed pages.
CPU split uses the explicit local count plus the 0/1 onlining input,
falling back to the copied online count if zero. Invalid zero divisor
or signed-int sum overflow is refused, not passed to a C expression.
On the pinned x86-64 C/GCC integer convention the unsigned quotient
assignment to int narrows to low 32 bits with the sign bit; the final
signed maximum with batch*4 is retained. NOMMU high returns zero.
The original sysctl admits zero or at least 8 through INT_MAX.

Three separate scalar HIA exports independently implement batch,
total-page selection and high-value calculation. The high-value adapter
accepts positive batch 1–63 and bounded copied CPU counts. Under NOMMU
its high and the additional total-page adapter return 0; the original
function has no total-page calculation in that configuration. The
typed caller receives exactly 72 immutable bytes, nine u64 little-endian
words: mode (0=batch,1=minimum high,2=maximum high), MMU (0/1), managed
pages, low watermark, watermark boost, local CPU count, onlining 0/1,
online CPU count and manual fraction. A zero manual fraction uses
low watermark for minimum, managed/8 for maximum; nonzero uses the
same managed/fraction policy for both. Mode 0 independently computes
the original batch so does not require a CPU divisor. The original
caller supplies a legitimate batch to both high modes. Bad domain,
length or MMU-high divisor returns UINT64_MAX. The standalone total
provider alone can legitimately return UINT64_MAX.

The actual original C fixture includes the full original bodies,
caller calculation prefix, original watermark access and rounddown
macros, and two separately compiled MMU/NOMMU configurations.
Its constant-size local CPU count functions represent explicit copied
values, not real kernel CPU masks. Type-equal min/max adapters
evaluate once; the C NOMMU build suppresses warnings for inactive
parameters/functions only. Six full original source blobs and
14 original excerpts are bound by exact hashes.

Reproduce:
```sh
python3 -I -S -B tests/linux_pcp_zone_config_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual report](evidence/native-linux-pcp-zone-config-v1.json):
the native typed gate24 admitted 2 objects, 7 records, 3 relocations.
The typed route matched 24,674 cases, including 11,262 original MMU C,
12,276 original NOMMU C and 1,136 domain refusals; 25,906 separate
scalar calls matched 19,572 original-C cases, 6,186 NOMMU total adapter
cases and 148 domain refusals. There were 20 actual protected readonly
or inaccessible-page calls, 3 graph refusals with output untouched,
and 10 genuine admitted semantic mutants detected. A real protected
16KiB pthread stack replayed all 24,674 typed cases with 4KiB caller
reserve and two actual guard faults. Conservative bounds of 8128,
11488 and 12448 bytes pass the unchanged scalar 16KiB gate.
The linked caller's raw 4696/conservative 18208 fails that gate
and is **HOLD** for deployment, despite the isolated protected
host-thread observation. No real kernel/IRQ calling-chain qualification,
nor a PCP allocator rewrite, is claimed.
