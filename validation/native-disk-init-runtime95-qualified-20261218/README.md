# Runtime95 descriptor coordination: source-bound qualification

The fresh runtime built from source
[`d420f7ae9447ef69dd580af6b6b69ca96d3f6b32`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d420f7ae9447ef69dd580af6b6b69ca96d3f6b32)
passed all 21 individual campaigns. These include 42 actual QEMU guest boots,
1,074 syscalls and 1,068 completed returns. The original final aggregation
failed because it expected 12 entries in a dictionary containing 11 top-level
compiler roles. The twelfth released profile is the timer's separate IRQ
compiler.

An independent aggregation using the corrected, published checker from
[`b21d94a3eaeec9e20b593fd56f4cd1ab9d78d585`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b21d94a3eaeec9e20b593fd56f4cd1ab9d78d585)
passed against the unchanged original source, runtime and all 21 original
reports. It verified the 11 top-level roles and the separate IRQ compiler,
including the IRQ release lock and qualification report. It performed zero
new native calls, guest executions or runtime rebuilds.

## Outcomes and their provenance

| Operation | Durable job | Result |
| --- | --- | --- |
| Original runtime95 build and campaign workflow | `1a288c9d9b8-774e-5087` | All 21 individual campaigns PASS; final aggregation FAIL; process exit 1 |
| Independent corrected aggregation | `1a28914cae4-774e-53f0` | PASS; process exit 0; original inputs unchanged |
| Earlier compiler diagnostic launch | `1a289029bfe-774e-52f5` | Historical execution outcome unknown; launch fenced; original request must not be replayed |

The first workflow remains recorded as **FAIL**. The independent result is
`PASS_BY_INDEPENDENT_CORRECTED_CHECKER`; it does not rewrite the earlier process
status. Both observed terminal processes reported complete, durable output,
without timeout, cancellation or truncated streams. The unknown diagnostic's
retirement record and later unit-quiescence observation remain separate facts.

The external checker wrapper explicitly binds `ROOT`, `SOURCE` and `WORKFLOW`
to the frozen runtime95 checkout. The checker's own `__file__` identity remains
the external published checker. The runner, wrapper, exact checker source and transaction records are retained
with this result. The completed remote input inventory reread 1,117 distinct
files, including 483 source inputs and 95 native objects. Its complete
502,088-byte manifest is now published as `input-manifest.json.xz`. Direct
transfer stopped after 262,144 bytes when the documented host routes became
unreachable. The retained prefix and original canonical report contain enough
original identity records to reconstruct every byte. The recovered body matches
the full SHA-256 recorded by the original remote transaction exactly.

`input-manifest-reconstruction.json` records that recovery: 483 independently
matching source receipts, four agreeing ordered inventories of all 95 native
objects and the exact complete transferred prefix. This recovery executed zero
native programs or guests and did not reread the remote source files. The
original `input-manifest-reference.json`, `root-readback.json` and upstream
package inventory remain unchanged as records of the earlier export state.
The compressed prefix and portable recovery script are included so the exact
byte reconstruction can be repeated from the published evidence alone.

## What changed in the kernel

Runtime95 moves descriptor invocation counting and result publication into an
ordinary HIA coordinator. Its six machine argument words describe a read-only
2,128-byte request, a mutable 4,216-byte table/observation aggregate and a
mutable 72-byte GDT. The coordinator checks every shape before access,
increments its 64-bit counter, borrows only the original 4,200 table bytes for
the unchanged descriptor provider, zero-extends that provider's u32 result and
publishes the u64 result.

The 16-byte observation moves into existing padding immediately after TSS.
The GDT, IDT, TSS, contexts and four stacks retain their addresses. The old
observation slot remains reserved. The complete build contains 95 native
objects, preserves the 94 predecessor objects, and has 24 assembly CALL sites.
The three original bootcall metadata blocks remain 2,656 bytes, eight records
and five external calls. Their ordinary/privileged ABI boundaries are preserved.

## Observed campaign results

The canonical compressed report includes every original report below. Counts
describe their own campaign scopes; host, transport, control and guest entries
are not interchangeable.

| Campaign | Observed result |
| --- | --- |
| Descriptor host | 892 calls to the unmodified coordinator: 732 original-provider graph calls, 120 controlled-provider calls and 40 protected-memory calls; 10 additional compiled controls; 902 total |
| Descriptor production transport | 384 native calls; 48 zero-status admissions and 336 nonzero-status returns |
| Descriptor final-image binding | 119 rejected controls |
| Paging-activation binding | 98 rejected controls |
| Descriptor-activation binding | 81 rejected controls |
| Fatal-stop binding | 68 rejected controls |
| Paging binding | 62 rejected controls |
| Page publication binding | 62 rejected controls |
| CR3 refusal | 4 actual guest boots; 4 native refusals; zero syscalls or device-initialization calls |
| Boot stack | 48 rejected controls; unchanged capacity policy |
| Fault stack | 40 rejected controls; unchanged capacity policy |
| Syscall-exit stack | 57 rejected controls; unchanged capacity policy |
| Callback-completion stack | 19 rejected controls; unchanged capacity policy |
| CPL3 fatal-stop paths | 4 actual guest boots and delivered exceptions; zero syscalls |
| Normal runtime | 12 actual guest boots; 308 syscalls and 308 completed returns |
| Process runtime | 6 actual guest boots; 150 syscalls and 144 completed returns |
| Read-only media runtime | 12 actual guest boots; 308 syscalls and 308 completed returns |
| Default PIT runtime | 4 actual guest boots; 308 syscalls and 308 completed returns; 698 actual CPL3 IRQs and 35 additional idle IRQs |
| Original descriptor provider | 5,482 native case calls; 9 additional guard calls and 6 compiled controls |
| Bootcall aggregate controls | 105 rejected controls against a bounded eight-object inventory; zero native or guest executions |
| Activation observer | 6 test methods; zero native or guest executions |

The six process guests qualify the bounded single-init exit path. General
process ownership, wait/reaping and signals remain open. Default PIT results
do not qualify the scheduler, nested NMI, SMP or FPU handling. The aggregate
control fixture does not receive credit for the complete 95-object inventory.

## Stack bounds

All four proofs apply the original required-capacity rule:
`3 * maximum_stack_bytes + 4096`. No capacity policy was relaxed.

| Active stack | Maximum bytes | Required bytes | Configured bytes |
| --- | ---: | ---: | ---: |
| Boot | 20,320 | 65,056 | 65,536 |
| Fault | 3,984 | 16,048 | 16,384 |
| Syscall exit | 55,984 | 172,048 | 262,144 |
| Callback completion | 55,984 | 172,048 | 262,144 |

## Evidence identities

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `qualification-report.json.xz` | 978,916 | `3ad573168b31ba41c21fc531e8fde6c7d95f6d0dc743422aa3f1176f84f09d38` |
| Decompressed canonical JSON | 51,111,535 | `e661e06a9a75de54396ffc55d624bb1a4f9999bac9c32557387a17ab43a5a222` |
| Original complete build report | 36,450,986 | `0ee790651d999e9f636afada779904d55ea166c7cc36eb768b19f794d6af3252` |
| Corrected checker source | 24,348 | `6f26c1e032b36c66f95b9599111419de1852f9bf477ac03f426770fc7c5139ab` |
| Independent input manifest | 502,088 | `9c90780a45b45e63bf93d2991cf7a86b411d68a9058876e3e9dfc95a6eb9ca4c` |
| Recovered input manifest XZ | 46,672 | `989f9e3214c64819d03a64673bbaccdd8e704db22ce2da2a71f5331e7d709eae` |
| Independent transaction | 6,754 | `2adfc9838518452a68bde303bdc42bab865372c0cea9da6b63d5638989cbf3f3` |

The source tree is `dcf8a067118c95dd556921281337c8db63bc392f`; the corrected
checker tree is `965baab5fec540a06bf13f96e7758f7001cac2b4`. The canonical XZ
blob was independently decompressed in memory and its complete length/hash
and finite report counts were checked again before publication. The 51 MB
raw JSON was not duplicated into the local publication workspace. Original
remote artifacts remain retained.

`qualification-summary.json` provides a readable index of the original
reports, compiler identities, image and stack proofs. The canonical compressed
JSON is the complete aggregation record. `root-readback.json` records the
independent local inspection. `publication-manifest.json` binds the published
evidence files and their modes, lengths and hashes; `upstream-package-manifest.json`
retains the original package inventory and the export limitation observed at
that time. The updated publication inventory records the completed recovery.

From the repository root, use a fresh output directory to reproduce the
original manifest without a remote host or compiler:

```sh
python3 -B validation/native-disk-init-runtime95-qualified-20261218/reconstruct_input_manifest.py --output build/runtime95-manifest-recovery
```

The script verifies the retained canonical report, diagnostic and prefix,
reconstructs the original ordering and accepts the result only if all 502,088
bytes match the original complete SHA-256. Its local output paths may differ;
the reconstructed manifest and its compressed bytes are identical.

## Remaining gates

The complete current-image 82-target matrix and the whole-Linux rewrite remain
open. The historical successful 82-target run belongs to its original
90-object source and is not transferred to runtime95. The separately published
runtime96 source `f0665c86b066403a75f33e584107eb8c087aa03b` has its own build and
24-campaign workflow. Its results receive no execution credit from runtime95.

`complete_runtime_matrix_qualified`, `full_hia_rewrite_complete` and full Linux
acceptance remain false/`HOLD` in this qualification.
