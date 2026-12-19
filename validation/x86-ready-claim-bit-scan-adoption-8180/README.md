# Ready claim: one existing call adopts the bit-scan implementation

This packet changes the existing `src/x86_native_ready_claim.hepta` source call. In exported `f0`, block `select` now calls `f2` instead of `f1`. The appended `f2` is the complete canonical `native_x86_ready_choose_bit_scan` body with two identifier substitutions. Its `f3` helper is the complete canonical `native_linux_fls64` body with one identifier substitution. The reachable path is **f0 → f2 → f3**.

Status: **source adoption and exact source relationships checked**. The modified kernel-profile module and ordinary slice have not been compiled or run for this packet. This is source composition of the library implementation, with no external ELF import added. The earlier 345,052-call ordinary selector result remains evidence for the prior canonical composition, not an execution of this new caller.

## Existing source and build path

The earlier audit read 497 whole sources and found 38 exact old selector definitions in 16 files, with 31 syntactically export-reachable copies. These are copies, not 38 direct library calls. It records the existing `f0 → f1` edge in this 4,615-byte ready-claim module.

The existing `tests/test_x86_native_ready_claim.py` reads this source directly, compiles a self-contained object, requires no undefined symbols and links/invokes exported `f0`. That old test was read only as text. The inspected root Makefile contains no direct reference to the ready-claim source or test. This change therefore reaches an existing claim-source call, without claiming default boot or copied composed-dispatch adoption.

Primary repository sources at the inspected baseline:

- [Caller audit](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/validation/hia-library-caller-static-audit-8180/audit.json), blob `8791e782544795f890e88198c49fbf1364050d5d`.
- [Original claim](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/src/x86_native_ready_claim.hepta), blob `a8da731837ffe765cb75ff761d7f756e1e74231a`.
- [Direct consumer](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/tests/test_x86_native_ready_claim.py), blob `3e231bdaef32116d817863a4e8c4f14ac3830dd2`.
- [Canonical selector](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/src/x86_ready_choose_bit_scan.hepta.in), blob `e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c`.
- [Canonical fls64](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/src/linux_bit_scan.hepta.in), blob `e14280f013433cae97b001e80c2accbfbb2a4f32`.
- [Prior ordinary result](https://github.com/TrillionniumFoundation/HeptaKernel/blob/1722fee59c5ca8af35eac0a3d606ec71072c9b70/validation/x86-ready-bit-scan-native-8180/actual-01/actual-result.json), blob `409f05dc39ce35463841c4d230a73db87f267ac5`.

## Exact change

| Role | Before | This source |
| --- | --- | --- |
| Profile | `hepta.hia.program.kernel-tlb.v1` | Unchanged |
| Exports | `f0,f1` | Unchanged |
| Call at `f0/select` | `call(mask,num,cursor)` → `f1` | Same arguments/u64 result → `f2` |
| Public legacy `f1` | Old circular selector | Entire function unchanged |
| New local `f2` | Absent | Canonical selector body, definition and helper names projected |
| New local `f3` | Absent | Canonical fls64 body, definition name projected |
| External source imports | None | None |

The new source is 7,333 bytes, blob `e84c5d490e0d556a386af425a5f10414087d9bba`, SHA-256 `dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e`. The entire original is frozen in this packet. The derivation contains the one exact line replacement and appended suffix; reversing both reproduces every original byte.

All other `f0` bytes remain unchanged: pointer/alignment checks, count 1..32, cursor bound, ready-mask decoding, generation exhaustion, chosen-task check, generation increment, both CAS operations, mfence and return codes 64/65/66. This is source preservation, not new atomic or memory-ownership qualification.

## Selector semantics

Both old and new selectors reject counts outside 1..64, cursors outside count and high mask bits above a non-full width; empty masks return 64. Circular distance after the cursor visits higher indices before wrapping to zero. The new selector takes the least set bit from that higher-index suffix if nonempty, otherwise from the whole mask. This picks the same first index as the old circular loop.

Cursor 63 avoids a shift by 64. Otherwise next lies in 1..63; `1 << next` is defined and its wrapped negation forms the high suffix. The nonempty choice isolates its low bit with `bits & (0-bits)`. The unchanged fls64 returns its u32 position in 1..64; widening and subtracting one yields index 0..63. The provider retains its original bounded loop. No speed or hardware-bit-scan claim is made.

The caller's count 1..32 and decoded low-32-bit mask are included in that contract. If a smaller count excludes a set high bit, code 65 reaches the unchanged rejection before CAS. Equal selector results justify the source-level preservation argument; compiler acceptance and actual atomic behavior remain separate questions.

## Compiler compatibility is a real remaining condition

The retained 810,457-byte ordinary compiler, blob `56a78bd57f33313b8ecbec3a87cf10794940956f`, SHA-256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`, is the locked link-views compiler. Its saved whole candidate source matches the lock's SHA `10e7bc6d9161741693042eb51a287a14b193930222e504554bc30eba85e4c05e`.

Read-only inspection of its complete authoring `compile()` admission and `parse_effects()` functions shows that it does **not** admit the kernel-tlb header or the privilege/atomic effect vocabulary. Its five admitted profile branches are link-views, view-link-compiler, link-scalar, link-compiler and Core program.v8. Its authoring source has no x86.atomic or x86.fence operations. Merely changing the module header to link-views would leave the unsupported effect/operation requirements.

The existing ready-claim consumer instead fixes compiler SHA `970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4` and compiler-source SHA `42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715`; the old saved claim report binds those same identities. These are not the retained ordinary compiler. The whole modified caller therefore remains source-only pending matching compiler provenance and a fresh compiler-only result. No incompatible compiler trial was made. `compiler-compatibility-source-review.json` preserves the exact source evidence and scope.

## Pure arithmetic slice

The 2,786-byte slice, blob `860020714f716fa1fdda65674bca75c8bb7e157c`, has link-views header and `exports(f2)`. It contains exactly the modified caller's `f2` and `f3` bodies, omitting `f0`, old `f1`, pointers, buffers and atomics. There are no external imports. This is the input compatible in source profile with the retained ordinary compiler.

The preparation recipe describes a separately undertaken future ordinary validation using the unchanged reviewed C fixture through `-Dnative_x86_ready_choose_bit_scan=f2`. Its oracle enumerates circular distance. Expected 345,052 calls, 7,100 cycles and group/result counts are expectations, not new observations. Object identity remains null. The recipe requires original terminal/stream custody and whole object-to-linked-byte comparison. It activates no execution.

A later slice success would cover only that pure subgraph. It cannot qualify the complete kernel-profile caller, its atomic/concurrent behavior, a scheduler or a boot image.

## What ran

The new Node source checker read seven pinned files as data and checked whole identities, forward/inverse composition, the one modified call line, unchanged public f1, exact canonical body projections, local call graphs, pure slice, direct source consumer and unchanged readback. It imports only standard Node data modules. It is a finite source-byte checker, not a general HIA parser/typechecker.

Original data-check terminal `0b79d2` exited 0. The original report is 6,489 bytes, SHA-256 `8dc377daf4a8f8a3d286a2c8f5a0af3f951e843eb213e4cdb8d1d683b4c761d4`, Git blob `27694b39289562380e4dcf3464f4ba45b7ff3f6b`, status `EXACT_SOURCE_ADOPTION_RELATIONS_PASS`. An environment disconnection temporarily blocked its file read; after reconnection the original file was retrieved and matched the terminal's identity. It was neither reconstructed nor regenerated by replay.

HIA compiler calls: 0. C compiler calls: 0. Native unit invocations: 0. Old project execution methods: 0. Guest boots: 0. Ref changes by this author: 0. Previously stopped ordinary32 loading/ownership paths remain stopped.

Publishing adopts one existing source edge. Public legacy f1, all other selector copies, composed dispatch modules, workflows and default boot image remain unchanged. The next evidence items are the ordinary slice compile/unit if undertaken, matching whole-module compiler custody/compatibility, full object inspection and separately reviewed atomic/concurrent and broader caller adoption. A source READY closes none of those runtime items.
