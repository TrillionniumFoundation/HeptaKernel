# Native dynamic Linux bitmap zero, fill, and copy

This component supplies three additive HIA exports matching the dynamic-count LE64 paths of Linux `bitmap_zero`, `bitmap_fill`, and `bitmap_copy`. It removes the earlier component policy caps on captured extent and normalized count while retaining complete extent checks. This document specifies the qualification driver and its evidence boundary. Only terminal retained build/native/replay reports establish actual qualification; source/model/preflight checks alone do not. Default runtime adoption and full Linux acceptance remain **HOLD**.

## Original count arithmetic

The Linux input type is `unsigned int`. The HIA ABI carries the caller's full unsigned 64-bit scalar and explicitly selects its low 32 bits. The original `bitmap_size` alignment addition occurs in unsigned 32-bit arithmetic before conversion to a byte count:

```text
n = raw_nbits & 0xffffffff
required_bytes = (((n + 63) & 0xffffffff) & 0xffffffc0) >> 3
```

The maximum computed extent is 536,870,904 bytes. Normalized zero and the last 63 unsigned 32-bit values, `0xffffffc1` through `0xffffffff`, compute a zero extent. These are successful no-access operations after the ordinary extent checks. The driver exercises those values directly, including zero-length protected owners and raw-null metadata cases. It does not silently replace the original unsigned arithmetic with a wider mathematical rounding expression.

For a nonzero admitted extent, zero writes every required byte as zero, fill writes every required byte as 255, and copy copies every required source byte. Final-word bits beyond the logical count are included. Destination bytes after this original complete-word extent are preserved, and the entire source owner is unchanged. These are dynamic runtime-count paths; Linux compile-time `small_const_nbits` specializations are outside this qualification.

There is no component capture-length policy cap and no count policy cap. Complete captured destination extent must cover the computed byte count. Copy additionally requires the complete captured source extent before any store. A refusal returns unsigned `-EINVAL` and changes no owner bytes; an admitted operation returns zero. The implementation checks extents before entering its byte loop, returns directly for zero bytes, and never wraps its loop index over an admitted computed extent.

## Public ABI and physical owners

| HIA export | Logical parameter kinds | Physical arguments | Effects |
|---|---|---|---:|
| `native_linux_bitmap_zero64_v2` | `[7, 1]` | `dst, dst_len, raw_nbits` | 12 |
| `native_linux_bitmap_fill64_v2` | `[7, 1]` | `dst, dst_len, raw_nbits` | 12 |
| `native_linux_bitmap_copy64_v2` | `[6, 7, 1]` | `src, src_len, dst, dst_len, raw_nbits` | 14 |

Kinds 6 and 7 are captured readonly and mutable views. Each consumes two physical words; the scalar consumes one. An additive public-ABI check binds the original tool lock and rejects exports exceeding its six-register-word ceiling before invoking a compiler. The original compiler, native prelink gate, ELF validator, and stack policy remain authoritative and unchanged.

All allocated cases keep two complete physical owners, indexed destination 0 and source 1. Zero/fill do not receive a source argument, but their unused source owner remains captured, compared, and protected against mutation. Copy requires separate nonoverlapping source/destination owners; overlapping `memcpy` use is outside the contract. HIA views admit byte alignment. Original-C effective pointers are projected to eight-byte alignment by adding at most seven bytes inside each separately captured owner. The entire projection, padding, logical prefix/tail, and canaries are recorded, rather than observing only the written slice.

Two HIA owners, two C owners, and every pair across the two sides must have disjoint complete physical spans, including inaccessible guard pages. The protected child maps source owners readonly and destination owners writable. Exact logical required ends are counted individually from actual addresses and physical geometry; interior alignment padding is not presented as a guard boundary. All three operations observe the unused source bytes even where the function has no corresponding source parameter.

## Locked original C reference

The dedicated source lock pins Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 23 complete original files, 13 unchanged selected regions totaling 1,460 bytes, and five unchanged function definitions totaling 882 bytes. The reference helper retains the original `bitmap_size`, alignment and constant macros, bitmap functions, and actual generic memory providers. It builds the explicit GNU LE64 dynamic-count profile and records the complete tool and source provenance.

The wrapper signatures are:

```c
void oracle_bitmap_zero(unsigned long *dst, unsigned int nbits);
void oracle_bitmap_fill(unsigned long *dst, unsigned int nbits);
void oracle_bitmap_copy(unsigned long *dst, const unsigned long *src,
                        unsigned int nbits);
```

The copy bridge deliberately reverses the HIA source/destination order into the original C destination/source order. Every count is explicitly reduced to `ctypes.c_uint32`. Actual C return values remain `None`; no numeric result is invented for these void functions. HIA status and C return type are checked separately, then all complete owners and the actual admitted destination byte range are compared.

The campaign builds its own fresh C pair. Both files must be byte-identical, have only the three declared exports, no unresolved symbols, and no `DT_NEEDED`. It checks actual compiler dependency output against the staged input set, records the child environment and GCC toolchain identities, and retains every command/stdout/stderr. Preliminary C builds and file-only preflight checks remain labeled separately.

The helper's first preliminary attempt added invalid `_Static_assert` expressions inside wrappers using runtime parameters. The original compiler rejected that preparation. The failed directory and its outputs are retained. The corrected helper removes only those three wrapper assertions, preserving the original C/macros, dedicated lock, and valid global assertions on the expression width and wrap boundaries. A fresh preliminary pair and file-only audit pass before native campaign inputs are frozen.

## Native plan and evidence

The current catalog derives this plan; terminal reports must confirm the actual counts:

| Group | Planned HIA calls |
|---|---:|
| Ordinary isolated cases | 4,146 |
| Allocated protected cases | 309 |
| Raw metadata/no-access cases | 1,033 |
| Retained-lifetime calls | 12 |
| Actual incorrect-module witnesses | 8 |
| Total | 5,508 |

The current admissible original-C plan is 4,017 ordinary-process calls and 257 protected calls, totaling 4,274. C is skipped for HIA metadata refusals and every raw-null case. Skips have no FFI attempt/return events and retain `argv=None` and `value=None`. Allocated skipped-C owners still have complete before/after snapshots. Raw cases have no fabricated resident owners and only execute a refusal or an admitted zero-byte operation; original C is never called with the null pointers.

Boundary coverage includes each count from 0 through 258 with several captured tails; complete-word extent shortages; counts and captures beyond the previous 32,768-bit/4,096-byte policy; all 64 destination/source byte-offset combinations for selected counts; independent high scalar carrier bits; the transition into the final-63-value unsigned wrap interval; and large computed-extent refusals. Six positive cases actually operate on 1 MiB, two per operation, with a further observed eight-byte destination/source tail. This does not claim resident execution of every computed size up to 536,870,904 bytes. Synthetic huge raw extents remain metadata probes.

The 12-call retained sequence mixes all three operations, successful writes, extent refusals, zero counts, wrapped-zero counts, high carriers, and caller edits to both source bytes and destination tail bytes. The same owner addresses and allocation generation remain live. Verification reconstructs each side's separate state through 11 exact previous-after → caller-update → next-before transitions and five declared byte assignments. No new allocation or input reinitialization is accepted as a retained transition.

Before each actual FFI call the driver journals its exact export and full ABI arguments; after a return it journals the exact result, including original void `None`. Full input/output mappings, canaries, alignment padding, raw metadata, and sealed library/text identity are checked around every call. Per-operation counts, skipped calls, no-access calls, wrap cases, unused-source observations, and the six 1 MiB cases are derived from saved records.

## Original build and incorrect modules

The source author and ABI define three complete HIA functions. The driver compiles one correct module and eight actually modified modules using the restored original ordinary compiler. Each module is compiled twice, passes the original compiled prelink gate, receives a standalone ELF check, and obtains complete export/call-graph stack proofs for all three exports under the unchanged 65,536-byte policy. A successful full build therefore has nine modules, 27 original compiler processes, nine native gate calls, and 27 export stack proofs.

The eight changed variants are `legacy-capture-cap`, `legacy-count-cap`, `wide-alignment`, `byte-rounding`, `skips-last-byte`, `fill-clears`, `copy-writes-zero`, and `returns-one`. Their safe witnesses test removal of obsolete policy caps, original unsigned-32 rounding, complete-word writes, the final written byte, fill/copy semantics, and return status. Every variant must produce the declared incorrect state or result and differ from the correct contract. Original C continues to execute its unchanged correct reference for eligible witnesses.

The compiler observer records exact `subprocess.Popen` audit events for both original compiler paths, with module name and argv. Attempted invocations are accounted separately from completed modules, so an early failed compiler invocation is not recorded as zero attempts. All failed commands, generated sources, stdout/stderr, and reports must be retained; corrections require a fresh output directory and a newly frozen source identity.

## Saved observation controls and replay

The verifier additionally applies 33 ordinary and 13 raw saved-observation corruption controls. These alter HIA status, actual C void returns, complete owner bytes, unused source state, final-word padding, the last admitted byte, wrapped-zero state, tails/canaries/alignment padding, actual pointer/extent/count carriers, copy argument order, skipped-C markers, cross-side overlap, sealed text identity, retained addresses and caller updates, and exact FFI events. They must all be rejected. These controls are distinct from the eight compiled incorrect subjects and add no target execution.

Saved replay runs under the unchanged execution audit and load/entry guards. It admits only the fixed trusted static decoder subprocess over each retained complete immutable HIA text section. The top-level build verification plus both native-part verifications check nine modules three times, for exactly 27 decoder invocations. It must record zero rejected attempts, a completed inactive guard, and zero new compiler, library load, HIA/C target, or guest calls.

Replay binds every source snapshot, original tool/runtime identity, build report, C reference report, native part path, complete observation/event journal, and retained transition. Both native parts must reference the same campaign build and C reference. The protected child must exit successfully, retain its full output/process receipt, and have its process group stopped. A valid part from another campaign is not interchangeable with the captured part.

## Run, retain, and interpret

Use fresh directories for each stage:

```bash
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_bulk_dynamic_v2_native.py \
  --build --core-compiler /path/to/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint --output /fresh/build
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_bulk_dynamic_v2_native.py \
  --run /fresh/build/report.json --output /fresh/native
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_bulk_dynamic_v2_native.py \
  --replay /fresh/native/report.json --output /fresh/replay
```

The closure includes the author, HIA/ABI/catalog/model tests, exact original-C lock/helper/tests and originals, the entire transitive native/ELF/stack/prelink support, non-Python tool inputs, qualified transport/audit modules, this document, dedicated workflow, and the actual tool-restoration helper. Exact push/PR workflow lists equal this sorted closure plus one pinned original-capsule glob. Unrelated root Makefiles, coverage documents, and new components are not broadly included. Every declared dependency change still triggers the full matrix; the workflow retains complete success/failure evidence.

A successful evidence bundle must retain all raw observations, events, commands, protected child captures, frozen inputs, original C regions/tool identities, original compiler restoration/capsule, preliminary failures and corrected checks, actual wrong variants, and audited replay. Its manifest must bind each member's bytes, hash, and permission mode with complete readback. A separate independent reader should reconstruct results and continuity without running target code and then verify all archive members against original evidence.

This demonstrates the recorded exclusive-access dynamic functions and physical cases. It does not qualify overlapping copy, concurrency/atomic behavior, compile-time specialized paths, every possible resident extent, guest integration, or default kernel routing. Retained absolute host/tool bindings are explicit; an archive is not a self-contained fresh-location restoration package unless that separate restoration has actually passed.
