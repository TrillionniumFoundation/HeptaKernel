# HIA kernel rewrite: implementation and qualification checkpoint

This checkpoint describes the code and retained evidence published through
[`52ea82c1`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/52ea82c16ddd916b3e92966156232b9476aba7a7).
The scope remains the complete pinned Linux baseline. Object counts identify
specific linked inventories; they are not percentages of Linux completion.

## Current integration work

The working branch selects runtime101. It preserves the ordered original
100-object inventory and appends one HIA callback dispatcher. The dispatcher
owns the bridge-result classification and the call to the original callback
completion provider. The assembly bridge transports all six argument words,
preserves the complete diagnostic result, and retains the full-width action
and refusal guards. There are still 25 assembly CALL sites.

| Work item | Completed evidence | Outstanding integration gate |
| --- | --- | --- |
| Callback dispatcher | 1,125 native host cases and 150 bridge-word cases; complete retained evidence package | Fresh runtime101 build, saved verification and actual runtime campaigns |
| Compiler-generated export wrapper | Real compiled-object proof includes the wrapper, internal body and exact original external relocation; seven static rejection controls | Re-run the full runtime qualification on the fixed checker |
| Full ext2 CI consumer | Original 82 targets retained in order, five callback targets appended; ten unit methods pass, including producer-import isolation | Execute and consume the complete 87-target matrix |
| Bounded waitid admission | 1,073 native calls and 148 Linux reference calls; separate saved verification | Connect to a separately qualified process implementation and syscall route |
| Standalone import-start coordinator | 2,600 host attempts: 2,599 returns and one expected control fault; compact graph requires 65,440 of 65,536 stack bytes | Shared original providers, complete image stack proofs and actual guest campaigns |
| Import-start assembly transport | Two assembled objects and seven static rejection controls; exact inverse derivation preserves all original resident symbols | Complete native102 image build and execution |
| Import-start final-load observer | Both ELF representations and every bootstrap relocation checked; 15 decoded rejection controls plus the seven assembly controls | Apply the observer to the real 102-object images and then qualify those images |

The import-start transport uses one HIA coordinator in place of the two direct
assembly calls to preparation and import. Its public roots are the original
4 MiB disk view, a 619-byte control view, and the original 9,024-byte state.
The control view consists of the existing 512-byte runtime root and a copied
107-byte request in existing alignment padding. The canonical request remains
in the read-only load segment. The copy is in writable storage and is borrowed
read-only by the importer; hardware read-only protection is not asserted for
that copy.

The final-load observer package uses inert native-symbol fixtures. It proves
the observer and bootstrap contract without executing a new kernel. Actual
102-object inventory qualification, all four stack proofs, and real PC/Q35
campaigns are separate required results.

## Runtime101 failed attempts and active retry

The fresh R3 attempt reached both final ELF images but failed the earlier
callback stack check. The actual compiler emits a public export wrapper, an
internal body and then the external completion-provider call. The corrected
proof traverses that complete path, requires the unique original relocation,
and includes its 144-byte wrapper debt. It retains the original provider graph
and all stack capacity and margin rules.

R4 used the corrected source at
[`d863f99c`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d863f99caecd654f55da3a8747e1b3fb5ca6f0c9).
It compiled all 101 objects, linked both images, and passed the actual new
callback and syscall stack proofs. The dispatcher bound was 3,352 bytes and
the callback completion peak was 3,584 bytes. The complete syscall maximum was
55,984 bytes; the required capacity was 172,048 of the existing 262,144 bytes.

R4 subsequently failed during the final complete verifier. The first exception
was `OSError(122, 'Disk quota exceeded')` while the stack decoder wrote its
temporary text file, before invoking objdump. The original failed report and
traceback remain retained. The traceback SHA-256 is
`5dceafc7e1c916e1b3ad0218078bee0cf6acef742ddd4684783348da175cd884`.
All four dependent R4 groups have empty result lists and receive zero static
or guest execution credit.

A fresh Python process using a task-private temporary directory decoded the
same 102,146-byte exec-start text into 15,969 instructions and reproduced the
original stack result exactly. R5 is a new full build using the same source,
548 recorded inputs and locked compiler profiles. It has compiled its 101
objects and reached full verification. Its build, saved verification, guest
campaigns and complete CI matrix must each report their actual outcome. The
temporary-directory precheck is not a successful R5 build.

## Evidence and implementation locations

- [Callback host evidence](../validation/native-disk-init-callback-dispatch-merge-20261221/README.md)
- [Compiled-wrapper proof evidence](../validation/native-callback-wrapper-stack-20261221/README.md)
- [Standalone import-start evidence](../validation/native-disk-init-import-start-main-20261221/README.md)
- [Import-start assembly evidence](../validation/native-import-start-bootstrap-20261221/README.md)
- [Import-start final-load observer evidence](../validation/native-import-start-loaded-binding-20261221/README.md)
- [Runtime101 CI consumer](../tools/qualify_ext2_runtime101_ci.py)
- [Complete ext2 workflow](../.github/workflows/native-ext2-vfs-syscall.yml)

The source map used by a producer and the source map used by its later
observer have separate identities. A later consumer import must not silently
expand an earlier producer's frozen map. The CI consumer now obtains the
producer map in an isolated Python import context and separately records its
own inputs. New image work uses authenticated predecessor/native maps plus
explicit image and observer dependencies. Every original frozen input and
artifact still has to match its recorded bytes.

## Whole-Linux completion ledger

The ledger at [coverage.json](../compatibility/coverage.json) pins Linux
7.3.4 at `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its inventory is explicitly
incomplete and `full_rewrite_complete` remains false.

| Inventoried obligation | Total | In progress | Not implemented | Fully verified |
| --- | ---: | ---: | ---: | ---: |
| Whole-system gates | 17 | 12 | 5 | 0 |
| x86 syscall-table rows | 422 | 40 | 382 | 0 |
| Source-family obligations | 347 | 3 | 344 | 0 |

The three partially implemented source families are `drivers/block`,
`drivers/virtio` and `fs/ext2`. The five gates without an implementation are
`scheduler-processes`, `concurrency-ordering`, `upstream-test-compatibility`,
`whole-system-workloads` and `full-hia-closure`. The remaining gates also need
their complete obligations satisfied for one exact candidate.

The immediate integration sequence is to complete runtime101 verification and
its 87-target matrix, while independently binding the import-start coordinator
to its original providers, both complete images and real guest observations.
The original providers, qualified predecessors and raw failure records remain
available until their successors pass the corresponding checks. Rewriting the
remaining architectures, drivers, networking, general process/VM behavior and
assembly bootstrap remains part of the original complete-kernel scope.
