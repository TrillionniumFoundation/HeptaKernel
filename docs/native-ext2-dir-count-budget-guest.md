# Device execution of the bounded directory count perimeter

This campaign links the published HIA count-budget caller to the complete
resident directory, field-plan, owned-page planner and privileged transfer
graph. The guest supplies original 64-bit register words. The HIA caller derives
its internal budget and the actual providers preserve FD/type/count ordering,
retained directory authority and ordered user-memory writes.

The selected caller is `src/ext2_dir_owned_count_budget.hepta`, published in
`aaccc8317eb8fea9a7ec979dcbd72173840b5e82`. Its complete source is 117,623 bytes,
SHA256 `49e44ec82a1700d7bb293968bf43bbdc02098c02ea58cfb5cfafbbde9e50aaee`.
The original caller, field planner, ordinary owner and compiler policies retain
their separate published identities.

## Qualification

The complete matrix passes on both PC and Q35. A fresh graph invocation made
24 real HIA compiler calls: two byte-identical compilations of each of the twelve
objects. The separate guest invocation compiled one original Core admission
gate, made one admission call, and executed sixteen guests. Its complete results
are:

| Observed quantity | Complete campaign |
| --- | ---: |
| Frozen source inputs | 229 |
| Device guests | 16 |
| Supplied architectural-frame transactions | 72 |
| Actual external native returns | 310 |
| Actual physical sector reads | 90,140 |
| Fresh full linked-case stack proofs | 8 |
| Required bytes for each proof | 99,952 |
| Existing stack allocation | 262,144 |

The largest native software peak is 31,928 bytes; the transport adds 24. The
unchanged policy requires three times this total plus 4,096 bytes of reserve,
within the original allocation minus its 64-byte guard. All eight proofs bind
the new caller's complete machine code; none inherits a historical bound.

Root and independent saved readers both pass, rereading all sixteen traces and
310 native returns with zero new compiler, gate, native-entry or guest execution.
Their result reports are byte-identical. Original and saved commands exit zero
with empty stderr. The preserved [complete evidence](../validation/native-ext2-dir-count-budget-guest-20261222/README.md)
contains the graph, original streams, complete source snapshots, cases/model
preflight, read/import audit, CI checks and both saved readers.

The file/model-only source audit found all 162 actually read repository files
inside the 229-file declaration. Missing-proof and wrong-schema saved-proof
controls are refused. CI trigger review covers all 229 declared inputs in both
push and pull-request filters. These readback/model/syntax controls contribute
no native execution to the figures above.

## Count and ownership contract

The native perimeter computes `max(0, min(4096, signed32(raw_rdx & 0xffffffff)))`.
The CPU-frame count, saved register count and original raw snapshot preserve all
64 supplied bits. Only the internal owner request receives the derived budget.
The transaction binds this internal request independently against the original
raw and saved frames.

| Location | Retained meaning |
| --- | --- |
| Raw frame offset 88 | Original RDX64 |
| System saved128 offset 79176 | Original RDX64 |
| System original raw snapshot offset 80536 | Original RDX64 |
| Owner request offset 40 | Derived signed-low32, 4,096-byte budget |
| Enumeration saved request | Same internal request and budget |
| Enumeration protocol original count | Original internal budget for that transaction |

Zero and signed-negative counts still enter the real directory provider. An
unbound FD publishes `EBADF`; a regular FD publishes `ENOTDIR`; an initial
directory with insufficient room publishes `EINVAL` after preserving any
leading-tombstone advancement. At EOF, the same zero-budget path publishes zero.
The phase return is `COMPLETE`; the Linux result is the raw frame's RAX value.

## Eight fixed case families

| Family | Main observed behavior |
| --- | --- |
| `large-count-4097` | Positive count above the stage size; complete small walk and zero-count EOF |
| `large-count-65536` | Larger positive count with the same bounded write window |
| `large-count-intmax` | Largest positive signed-low32 count |
| `signed-negative-first-live` | Negative count encodings, zero/high32 aliases, leading tombstones and EOF |
| `descriptor-before-negative-count` | Bad and regular FD priority, separate selected-OFD diagnostics, retained directory state |
| `high32-shared-dup` | High register words, a real dup setup and one shared directory cursor |
| `mapped-cross-page` | Fields spanning two owned pages and final `d_off` publication |
| `real-root-large-count-walk` | Bounded continuation through the locked real ext2 image, then zero/negative EOF |

Each family runs independently on both PC and Q35. The complete potential
4,096-byte write window is mapped for every supplied pointer. An INT_MAX-sized
address span is not asserted to be mapped. The real image and raw-format
tombstone image are read from a read-only virtio block device.

The independent cases module predicts results, selected OFD, cursor, generation
and emitted records from flat directory records. The separate complete-root
models predict every boundary. After each actual return, the binary observer
compares every byte and uses those observed roots for the next transition.
Nonpositive results must leave all physical user bytes unchanged; positive
results require actual replay and final-cookie publication.

## Native graph and observation

The graph contains twelve HIA objects. Nine ordinary objects carry nineteen
ordinary ABI records and seven external relocations. The User-view caller adds
five records and three relocations; the privileged terminal and snapshot retain
their original profiles. All ten linked relocations and the complete loaded
native text are checked in both ELF images.

The assembly fixture preserves the existing transport, root layout and action
checks. Its only call-target changes select the new begin export and the new
copy export for both copy and finalize. The linked stack proof uses the original
analyzer, original allocation and original margin policy, with the same 24-byte
transport debt. Each distinct linked case gets a fresh isolated file-only proof.
The saved reader requires every selected proof, its exact graph/link bindings
and the unchanged policy arithmetic.

The full observations include the raw frame, 122,880-byte system root,
1,336,192-byte owner root, surrounding guards, owned physical pages, page tables,
complete source image, native text and fixture inputs. Every device read and
external native return is counted from the actual saved trace. Internal model
events remain labeled as model operation counts.

## Reproduction and CI

The Make targets are:

```sh
make native-ext2-dir-count-budget-guest-graph
make native-ext2-dir-count-budget-guest
make native-ext2-dir-count-budget-guest-verify
```

Override compiler/runtime paths with `EXT2_DIR_COUNT_BUDGET_GUEST_*`. In particular,
`GRAPH`, `OUTPUT` and `SAVED_OUTPUT` select three distinct fresh directories.
These variables do not share the compile-only component's output namespace.

The directory-owner workflow captures the new runner's declared source closure,
bootstraps the unchanged User-view compiler, compiles the graph and runs the
sixteen guests plus saved verification. Its 33 steps contain 24 separately logged
deadlines totaling 16,140 seconds. The 294-minute job limit retains the original
1,500-second preparation/archive allowance. Local syntax validation and actual
hosted run outcomes are reported separately.

## Integration boundary

This suite establishes the bounded candidate and retained multi-call walk under
stable owned mappings. A single large Linux request can require more than one
internal candidate; whole-call equivalence requires an outer continuation with
one original architectural request and correct cross-candidate return/cookie
publication. Actual CPL3 entry/return, task image/owner lifetime, physical lease
activation, fault recovery and default-runtime routing retain their own gates.
