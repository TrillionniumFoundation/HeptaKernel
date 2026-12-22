# Genuine-boot paired-pool metadata, version 1

The original paired-pool HIA producer now runs in a separate 105-object boot
image after the genuine physical workspace claim, completed original loader
retirement and successful root-bound workspace lease. Six final actual guest
executions and a fresh complete saved replay passed. On PC and Q35, 64 and
128 MiB boots produce and validate one `HKDPAIR1` pair containing two genuine
`HKDDOM01` domains. Both 32 MiB boots return the original full-u64 `-ENOMEM`
because the right physical window is absent; the entire 49,408-byte public pair
remains zero and validation is not called.

This is a metadata bootstrap. The old `HKUSR001` claim remains intact. Its six
already staged pages overlap the new left-domain candidate's six page numbers,
and every one of those physical pages remains byte-identical. The candidate
records are explicitly uncommitted metadata: this experiment grants no second
live owner, overwrites or initializes no physical page, and performs no ownership
handoff. Anonymous, syscall, timer and user-entry consumers remain stopped.

## Actual native and image results

| Item | Result |
|---|---|
| Semantic caller | Unchanged `src/default_task_pool_pair.hepta` |
| Ordinary caller profile | `hepta.hia.program.disjoint.v1` |
| Actual original producer graph | Three whole objects, four exports, six ABI records, two external calls |
| Standalone pair policy requirement | 62,080 / 65,536 bytes, all four exports analyzed |
| Preserved predecessor | All 104 whole objects of the qualified workspace-lease image |
| Added object | The original paired-pool caller only |
| Shared providers | Two exact original PMM objects already present in the predecessor |
| Final image | 105 whole objects, 135 declared external rel32 calls |
| Image forms | Complete native text, metadata, symbols and observer bound in ELF64 and ELF32 |
| Complete reachable boot maximum | 20,320 bytes |
| Unchanged boot policy | `3 * 20,320 + 4,096 = 65,056`, within the fixed 65,536-byte stack |
| Other fixed stacks | Fault 16,384; syscall 262,144; IRQ 262,144 bytes, unchanged |
| Final actual guest matrix | Six boots: four public pairs and two missing-right-domain refusals |
| Live observer writes | Zero memory, register or code writes |

The pair graph uses the original strict builder, unchanged compiler qualifications
and native cap24 admission gate. Each of the three subject objects is emitted
twice with an empty PATH. The original standalone report keeps its original
limited scope; the separate image and guest report establish the new bounded
firmware/root relationship. No prior source-only or standalone report is
relabeled as a guest qualification.

| Whole object | Bytes | SHA256 |
|---|---:|---|
| Pair caller | 96,752 | `a4b646a5182111025971418fed389b73f3690650a73ce82e47709776c2123174` |
| PMM discovery | 24,912 | `bc3b888499baf36a8b9649594e2ef9858264ff88521c235d50400444ea247f3d` |
| PMM pages | 27,688 | `e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7` |

The unchanged HIA source SHA256 is
`b95f8ab293d549179772a71d1d0d03e7a97ba69c036eb3674c0b0b510fce98a2`.
Each PMM object is byte-compared with its unique matching predecessor object
and shared once. No provider implementation, lock, export or capacity changes.

## Resident roots and exact transport

The original lease image ends at `0x4e7000`. New roots follow it in BSS, with
these actual addresses in both loaded ELF forms:

| Root | Complete interval | Bytes |
|---|---|---:|
| Public pair | `[0x4e7000, 0x4f3100)` | 49,408 |
| Private pair work | `[0x4f3100, 0x500200)` | 53,504 |
| Status/call/done observations | `[0x500200, 0x500228)` | 40 |
| Page-aligned resident end | `0x501000` | — |
| Retained resident ceiling | `0x5de000` | — |

The image checks equality of every original writable symbol address and all
four fixed stack extents. Every new root excludes the original roots, claim,
lease records/snapshots and stacks. Executable content remains below the
original `0x400000` data base. Initialized writable bytes and original BSS-zero
admission remain intact; no initialized tail is introduced.

The lease completion branch reaches new transport inside the original admitted
boot-flow region. The transport tests the actual full RAX lease result and stops
on failure. It supplies exactly six machine words to original pair init:

```text
boot_work, 16384, private_work, 53504, public_pair, 49408
```

A nonzero init result skips validation. Success calls original validate with:

```text
boot_work, 16384, public_pair, 49408, private_work, 53504
```

Returns are stored as complete u64 values. Five observation words hold init
status, validate status, init-call count, validate-call count and done. An
uncalled validate has count zero; its zero-initialized status does not denote
successful validation. The transport ends at the original halt. No assembler
implementation replaces the HIA pair algorithm.

Every transport byte, complete argument extent, call target, branch and result
store is bound to both ELF forms. The original whole-native binder is extended
by explicit forward-and-inverse inventory changes from 104/133 to 105/135. The
lease geometry/transport binder has explicit resident-end and branch-boundary
changes. The original stack analyzer, admitted regions and reserve policy are
unchanged; both pair exports occur in its complete reachable graph.

## Six actual guests and complete observations

| Board | RAM | ext2 blocks | Init | Validate calls / result | Public pair |
|---|---:|---:|---|---|---|
| PC | 64 MiB | 1 KiB | 0 | 1 / 0 | Complete pair and both domains |
| PC | 128 MiB | 4 KiB | 0 | 1 / 0 | Complete pair and both domains |
| PC | 32 MiB | 1 KiB | `0xfffffffffffffff4` | 0 / uncalled | All 49,408 bytes zero |
| Q35 | 64 MiB | 1 KiB | 0 | 1 / 0 | Complete pair and both domains |
| Q35 | 128 MiB | 4 KiB | 0 | 1 / 0 | Complete pair and both domains |
| Q35 | 32 MiB | 1 KiB | `0xfffffffffffffff4` | 0 / uncalled | All 49,408 bytes zero |

QEMU starts paused with an entirely nonzero physical-workspace payload and
distinct guards. The original claim must actually zero it. The original loader
fills five ELF pages and completes retirement. Hardware breakpoints capture the
real pre-lease state and successful lease boundary before pair init. The final
snapshot is at the unchanged halt. The CPU stays on one BSP with IF clear, CPL0,
the same CR3 and fixed boot-stack endpoint. No instruction or register is patched.

Complete original claim control (24,640 bytes), retirement receipt/state (80),
boot work (16,384), user claim (12,288), runtime (512), system context (122,880),
lease/request/snapshots, payload and guards are retained and compared. Every
one of the 3,072 live table words is compared across pair execution; only the
original narrow monotone hardware A/D changes are admitted. Complete RX bytes
are compared at every stopped boundary.

The unchanged independent pair oracle consumes the actual boot record without
parsing or interpreting HIA. Its complete predicted public pair and 53,504-byte
private work are compared against native memory. Success includes the exact
boot snapshot and both original domain layouts. Refusal retains the original
private failed candidate and publishes no public pair. Model provider traces
remain model attribution, not an instrumented native import counter.

The model chooses six or twelve candidate page numbers before native pair init.
Read-only QMP observations compare every candidate page before and after:
24,576 bytes per refusal and 49,152 bytes per success. The old six staged pages
are also observed through the original independent PMM decoder. Their exact
intersection with the candidate's left domain is six pages on every boot.
That overlap is uncommitted metadata, never permission to reuse physical pages
still represented by the old claim.

## Frozen evidence and saved gates

| Report | Bytes | SHA256 |
|---|---:|---|
| Original pair native graph | 166,649 | `f829c4d8188db8c4eac0e290d3852338cc245060d9ee36287bae2194a2329afc` |
| Final 105-object image | 1,550,076 | `45dba28517a0dbf322f61e68b30082ca1bfd04f20cc773cfa5473d31dc135b77` |
| Final six-guest matrix | 4,561,111 | `787d47a5eeaf04249a051f6375b70506af9e44a7275e84d00e2d2c8a8c251b1c` |

The final frozen source root on ai395 is
`/home/qq/heptakernel-637657-task-pair-bootstrap-v1/runtime-source-r3`.
The native graph, final image and final guests are in `native-r1`, `runtime-r3`
and `guests-r2` beside it. A new Python process replayed the complete saved gate
with zero new compiler calls, subject calls or guest boots. The final guest
closure binds 600 source files.

A separate saved-only reviewer also passed the complete original gates,
210 whole-object/ELF bindings and every full-memory comparison in all six
machines. Its 22 negative controls reject altered public/private bytes, a
truncated full-u64 `-ENOMEM`, a falsely called validator, changed old roots or
pages, observer writes, changed six-word arguments/call/guard/stop transport,
changed native text and reordered qualified objects. The reviewer blocks native
library loading, compilers and QEMU across its child processes. It allows only
the explicitly pinned historical saved verifiers and read-only binutils.
The first review attempt omitted the separately pinned original pair verifier
from that execution whitelist; its failure and logs remain retained. The second
review adds exactly that bound verifier and passes, with zero new subject calls
or guest boots. Its immutable 780,448-byte report has SHA256
`274e44fa68399cf3269ba606fe9b3536d696cdd0060fa67b5d3e6facff709d25`.
The complete report is delivered losslessly as `independent-review.json.xz`,
with a separate readable summary; it is not replaced by that summary.

The original 104-object verifier and original three-object pair verifier each
run from their own unchanged frozen source root. Historical shared Python helper
versions are not merged or substituted to satisfy a source pin. Every original
object, source, tool, report and required absolute path remains bound. The
full-101 historical verifier retains the explicit additional dependency boundary
documented by the predecessor lease capsule.

Failed attempts remain retained. The first image put the transport outside the
original analyzer's admitted assembly region and was refused. Its replacement
moves the transport inside the original boot flow; the analyzer itself remains
unchanged. The first six-guest matrix completed all six actual machines, then
failed final JSON replay because new model-receipt tuples became lists during
serialization. Complete recorded observations were independently found equal
after JSON representation. That failed report and all six machines remain
unchanged. A fresh source root canonicalizes only the new receipt, rebuilds the
image, and reruns six actual guests plus the complete fresh saved gate. Twelve
actual boots are therefore retained; six belong to the final qualified matrix.

## Reproduction

Use the original qualified ordinary compilers and the retained exact 104-object
lease report. Every output directory must be new:

```sh
python3 -B tests/default_task_pool_pair_build_support.py \
  --core-compiler /qualified/core-compiler \
  --views-compiler-dir /qualified/views-compiler \
  --disjoint-compiler-dir /qualified/disjoint-compiler \
  --output /fresh/pair-native
python3 -B tools/build_disk_init_task_pair_bootstrap_v1_runtime.py \
  --prior-report /retained/lease-runtime/report.json \
  --pair-report /fresh/pair-native/report.json \
  --output /fresh/pair-runtime
python3 -B tests/test_guest_disk_init_task_pair_bootstrap_v1.py \
  --runtime-report /fresh/pair-runtime/report.json \
  --qemu /qualified/qemu/runtime/run-qemu \
  --qemu-binary /qualified/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /fresh/pair-guests
python3 -B tests/replay_disk_init_task_pair_bootstrap_v1.py \
  --report /fresh/pair-guests/report.json
```

`tools/task_pair_bootstrap_v1.mk` supplies matching native, runtime, guest and
saved targets. `--single` is a bounded PC/64 MiB preflight, not a six-case result.

The source/results delivery and exact evidence status are under
[`validation/task-pair-bootstrap-v1-20261222`](../validation/task-pair-bootstrap-v1-20261222).
Large raw evidence remains retained on ai395 while archive delivery proceeds;
an incomplete transfer is never described as a complete downloadable capsule.
The new increment is sealed as a 5,666,948-byte archive, SHA256
`200b11e557a5069bffd3f331eb91b5b98556eaa81506259bdd0fc71afb7fa2f9`:
1,637 archive members retain 339,081,786 unique raw payload bytes and 8,161
original aliases. Every member was compared against complete original bytes
and file mode. The 231 unchanged external aliases are explicitly bound to the
separate sealed lease capsule; its payload members and referenced alias bytes
were reread. `package_evidence.py` records the exact dependency instead of
duplicating or rewriting historical reports. Archive GitHub transfer remains
`PENDING` until its complete readback and publication receipt say otherwise.
The earlier lease archive and strict upstream dependencies remain separately
identified. Restore original paths only where authorized and preserve their
bytes/modes; do not rewrite reports or substitute tools to disguise relocation.

## Remaining boundary

This closes genuine original boot/claim/retirement/lease to an actual validated
pair metadata producer with disjoint resident roots. It supplies a concrete
input for subsequent ordinary domain-context initialization. Physical ownership
handoff for the old six staged pages, page initialization, live paired grants,
compatible runtime consumers, task execution and general Linux acceptance
remain separate requirements. SMP, NMI reentry, DMA concurrency and transferable
physical ownership are not qualified by this exclusive BSP experiment.
