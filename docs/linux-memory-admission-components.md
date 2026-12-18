# Memory admission integration

## VM accounting: compiled objects and integration checks

The current HIA VM coordinator and SSA-corrected accounting adapter both pass
two original-e8f compilations. Their respective objects contain **205,896** and
**24,776 bytes**; each pair of complete compiler outputs is identical, and all
four calls exit successfully with empty error streams. Independent inspection
checks the complete original archives, ELF sections, symbol tables, metadata and
external CALL relocations. [The VM review](../validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/independent-object-review.json)
and [the adapter review](../validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json)
record these results. The earlier duplicate-SSA refusal and its original empty
streams remain preserved with the two-token correction.

The adapter stages a mapped-page projection in private scratch and admits commit
after the original global epoch advances. It checks the ready bit, both epochs,
the official extension header, old counters and proposed counters before writing
official state. Successful commit consumes the ready bit. The outer
HKVMC002/HKVMR002 version remains 2; the separate HKMMAC03 accounting extension
starts with eight pages, including both fixed copy pages. PROT_NONE pages remain
owned mapped pages.

[The reviewed 99-object linker](../docs/disk-init-vm-stat-account-linked-graph.md)
retains 97 original objects, replaces the VM coordinator and adds the accounting
adapter. [The input restorer](../docs/disk-init-vm-stat-account-linked-input-restoration.md)
preserves the complete 113-file parent graph and both 18-file original compiler
packets. [The 13-root stack driver](../docs/vm-stat-account-thirteen-root-acceptance.md)
preserves the original Analyzer and 65,536-byte boot-stack limit. The
[ordinary native harness and controller](../compatibility/shared-vm-account-native-contract.json)
capture complete before/after buffers under three protected memory placements
and compare them with an independent mapping-set model. Linux publication events
in that component test are simulated inputs. All four integration programs are
complete source with reviewed interfaces. The ordinary native CI is now activated
with the two original object identities and the independent source review. It
runs one C build/link and one native harness process; its 26 inputs, 79 raw
archive members and complete three-placement binary captures share the original
resource limits. [The CI source review](../validation/shared-vm-account-native-ci-source-8180/root-source-review.json)
checks the unchanged original supervision and complete source/workflow relations.
The 99-object graph and restorer now bind both actual original-e8f compilation
packets; their [independent binding review](../validation/disk-init-vm-stat-account-linked-bound-8180/independent-review.json)
retains the original function bodies. The [99-object link CI](../docs/disk-init-vm-stat-account-linked-ci.md)
has completed its one original linker invocation: the 99-object child passes
and produces a 2,613,680-byte image with 111 exports, 96 imports and 136 CALLs.
The parent CI fails at its final unchanged 128 MiB file-budget gate after
packing duplicate raw group files. Its original failure, log and official run
records remain preserved. All 805 uploaded ZIP members have since been read in
full, including CRCs, whole hashes and the exact original 159 graph files.
Independent ELF image qualification now passes for all 159 files and the
complete 2,529,793-byte text, both symbol tables, four metadata sections and all
136 CALL operands. A new Inspector
source package has future image identities unbound. Its early-failure setup
budget correction now passes [independent source review](../validation/vm-stat-account-new99-inspector-ci-source-8180/independent-source-review.json):
only one budget function changes, and the original process code and limits remain
unchanged. New Inspector and 13-root stack results remain pending. The original link
child success and parent export failure are recorded separately. The finite
ordinary native result is qualified below.

The [new99 whole-byte image reader](../docs/disk-init-vm-stat-account-linked-image-byte-review.md)
and [13-root stack collector](../docs/vm-stat-account-thirteen-stack-ci-source.md)
now pass independent source review and local syntax checks. Their complete
original-source inverses and unchanged limits are retained. The actual image
reader passes with every function unchanged and only its two raw identities
bound; its saved-data process exits successfully in 4.075 seconds. The stack plan
uses one 172-file raw input set and five direct archive groups; its 271 physical
roles remain subject to actual measurement. All future execution bindings stay
unbound. [The original failed link CI](../validation/vm-stat-account-linked99-ci-50187173430/original-export-failure.json)
and [complete ZIP custody](../validation/vm-stat-account-linked99-ci-50187173430/complete-zip-custody.json)
are preserved without repeating either original HIA compilation or the linker.

The [complete original packet](../validation/vm-stat-account-linked99-ci-50187173430/complete-packet-custody.json)
contains 18 nested archive occurrences and 53 outer members, all checked in full.
Its original 13,329,486-byte gzip is retained as 13 complete Git transport parts.
The 356 duplicate packing files total 40,336,190 bytes. The original parent CI
failure remains separate from the successful linked-image review; the archived
pre-export parent receipt does not turn that failed run into a successful run.
[The actual whole-image review](../validation/vm-stat-account-linked99-ci-50187173430/independent-image-review.json)
and [root completion record](../validation/vm-stat-account-linked99-ci-50187173430/root-completion-review.json)
bind all original files without running their machine code.

The previously successful power module's [complete original archive](../validation/completed-ci-observation-8180/pow/root-complete-archive-review.json)
is now independently recovered and checked: nine archive nodes preserve 213
logical files and 34,419,386 logical bytes. All eleven original gzip transport
parts, the complete recovery job log and its original marker JSON are retained.
This saved-byte check invokes no compiler, solver or native subject.

The byte-swap module's [complete original archive](../validation/completed-ci-observation-8180/swab/root-complete-archive-review.json)
also passes independent saved-byte review: nine archive nodes, 251 logical files
and 35,158,986 logical bytes are preserved through all eleven original transport
parts. Complete sqrt, gcd, pow and swab archives are now retained. The native
component CI and complete independent saved-byte numerical review have succeeded. Its [independent reader](../docs/shared-vm-account-native-independent-saved-review.md)
has reviewed source, including the corrected decompression-helper interface.
The [single-case graph archive recovery](../docs/vm-stat-account-linked99-archive-recovery.md)
is prepared with actual artifact identities unbound. Neither source-only package
supplies a new runtime or whole-kernel result.

The native component now has [complete independent saved-byte qualification](../validation/shared-vm-account-native-ci-50186489685/independent-saved-byte-review.json):
all 79 original archive members, 429 actual stage/commit entries and 978 whole
before/after records pass. Three captures contain 88,192,224 bytes. Independent
mapping sets, refused-commit immutability, consumed ready bits, complete buffer
continuity and cross-placement equality agree with the original observations.
The whole physical charge is 107,747,215 bytes under the unchanged 128 MiB limit.
The first independent-reader descriptor omitted required CI provenance fields;
that failed attempt is preserved, and the corrected descriptor passes with every
reader function unchanged. No original compiler or native campaign was repeated.
Actual shared-VM boot/caller integration and SMP/IRQ qualification remain open.

Same-object outlining reduced the known source-derived requirement from 71,440
through 66,064 to 65,104 bytes. That estimate is not the new machine-code stack
result: all 13 roots and previously unmeasured provider paths still require actual
analysis. The original five-root/98-object result qualifies only its own image.
Full Linux acceptance remains HOLD.

The original GCD archive is fully retained as 11 Git parts: 9 nested archives,
238 physical tar members and 222 logical files have been checked without
repeating the successful original tests.

This guide distinguishes the retained active runtime at
`255dbe3992576596bbbf57732f1fc01cb13714db`, inactive HIA migration sources and
their separately qualified component results. The [full-target audit](../validation/full-target-blockers-8180-20261216/audit.json)
retains its earlier inventory snapshot. A [fresh full-byte readback](../validation/full-target-blockers-8180-20261216/source-identity-readback-current.json)
at `51ab46f0af06cbcfdb47f728a4d44d10ec654c4e` confirms that the five audited
ledger/active-wiring files are unchanged. The new source and evidence below add
component progress; they do not reclassify a complete Linux obligation.

## Implemented HIA components

Six original CI jobs have now completed successfully: SWAB, per-CPU native composition, the original five-root stack check, and sqrt/gcd/pow. The complete original logs and reports are retained under [completed CI observation](../validation/completed-ci-observation-8180/root-saved-results-review.json). Independent BigInt arithmetic checks covered all **10,361 HIA result rows and 27,084 C comparisons** across the four scalar/SWAB suites. GCD retained all **14 UNSAT and 5 SAT** queries, including `terminal_factor_divides`; its original CLI run took **50.275336 s** under the unchanged **600 s / 1 GiB** limits. The earlier local SIGKILL remains preserved; the segmented observer and exhaustive alternative are not selected. The per-CPU **69-member original archive** was completely hash-checked and its fixture, full native stream and checked records match the already independently reviewed local results. The other complete saved archives are being recovered without test reruns. These component results leave new VM accounting, thirteen-root stack qualification and full Linux acceptance open.

The original SWAB HIA compilation is now retained as all **50 original files**: two unchanged original58c calls produced the same **2,896-byte ELF**, with two exports, **1,460 text bytes**, **672 metadata bytes** and no external relocations. ROOT independently checked the complete object structure, metadata prediction and all publication/inventory bindings. The separately passed local original SMT remains **7 UNSAT / 4 SAT**. The exact reviewed SWAB CI entry/workflow aliases are now enabled; local native execution and the new fixed-environment CI result remain pending. GCD's original SIGKILL remains recorded; its reviewed same-context observer preserves every byte of all **19 queries** in **20 original-pop/exit segments** and retains the original resource limits. See [SWAB original results](../validation/linux-swab-local-original-compile-8180/root-saved-data-review.json), [SWAB CI activation](../validation/linux-swab-integrated-ci-source-8180/root-activation-review.json), and [GCD observation source](../validation/linux-gcd-original-smt-pop-recovery-8180/root-source-review.json).

**Actual native and solver checkpoint.** The corrected per-CPU C caller harness now passes against the four unchanged original HIA objects: 14,784 fixture records, 15,231 target entries, and 15,744 independently checked rows. All 345 compositions were verified, including 135 raw-SUM-to-exact slow paths and 210 fast paths without SUM or exact calls. All 168 caller borrow refusals have zero target entries. The two failed preparation/build attempts, the system-header macro collision, and the exact seventeen identifier replacements remain in the complete three-archive record. The independent saved-data review also confirms each entire original HIA text section in the retained native executable.

The original sqrt, gcd, and pow objects were each compiled twice with the fixed original58c compiler. Three native campaigns passed 6,805 HIA numerical rows against 9,304 original Linux C values and nine explicit wrong-result controls. The complete 511-file, 34,717,073-byte original record is retained in an 11,187,618-byte gzip; a separate reviewer checked every member, input, native row, and linked HIA text section.

Original local Z3 C API observations now pass sqrt (37 UNSAT/5 SAT), pow (10/5), and SWAB (7/4). The original GCD solver child received SIGKILL after50.8079 seconds, before its600-second timeout; that failed observation and unchanged input remain retained while its cause is investigated. The per-CPU fixed-environment once-CI workflow is activated from the reviewed byte-identical templates. Local execution and GitHub CI results remain separate. These are finite component and local-obligation results; live CPU synchronization, ILP32 and full kernel acceptance remain open.

See `validation/linux-percpu-views-native-local-8180/independent-review.json`, `validation/linux-scalar-math-local-native-independent-review-8180/independent-review.json`, and `validation/linux-numeric-local-z3-capi-8180/`.

**SWAB scalar source checkpoint.** Added the HIA `__swab32(u32)` and `__swab64(u64)` byte-reversal functions with fixed Linux source mapping, complete ABI metadata, an integer/bitvector proof, and eleven SMT queries. Independent reviews cover the source, unchanged original-compiler observation path, and the finite native comparison against five original C routes. The bound observer changes exactly one qualification SHA; its whole inverse restores the original observer and all sixteen definitions remain unchanged. All forty prospective input bindings are exact. This checkpoint records source review; actual compilation, solver output, and native execution are tracked separately. See `docs/linux-swab.md`, `docs/linux-swab-native-validation.md`, and `validation/linux-swab-compile-bound-8180/independent-review.json`.

**All five original98 component stack roots now have actual local results.** One unchanged Analyzer invocation, followed by independent saved-data review, gives the largest required capacity as **64,576 bytes**, fitting the unchanged **65,536-byte** boot component budget with **960 bytes** remaining. All 126 original inputs, 389,580 decoded instruction records and the complete output bytes are retained; the Inspector's complete original gzip is now also stored directly in Git. This is the measured local Python 3.12.16 result; the separate GitHub run remains pending. External caller debt, interrupts and whole-runtime acceptance remain open. See the [complete result review](../validation/combined-outline-original98-stack-local-8180/root-result-review.json). The independently reviewed [per-CPU native caller tests](linux-percpu-views-native.md) now cover all eight existing object exports and the conditional READ/COMPARE/raw-SUM path; their actual native result remains separate.

**The scalar math matrix is now enabled for actual validation.** The independently reviewed `sqrt`, `gcd` and `pow` sources use three separate jobs, each with its unchanged SMT queries, two original58c compilations, canonical object checks and finite LP64 native comparisons. ROOT checked all 147 exact source bindings against this commit, complete source/workflow inverse relations and syntax. The fixed 128 MiB result budget, complete failure outputs and full artifact retention remain enforced. This source activation does not record an unobserved solver, compiler or native result. See the [ROOT source review](../validation/linux-scalar-math-integrated-ci-source-8180/root-source-review.json) and [validation contract](linux-scalar-math-integrated-validation.md).

**FOLD's complete original archive is now durably retained.** The full18,408,147-byte original gzip from run `50045197076` is preserved in47 ordered binary Git parts with an exact reconstruction manifest. Independent saved-data checking covers all278 actual ZIP files, all5 complete gzip/USTAR layers, all258 logical original files, and both unchanged compiler outputs. All2,533,376 previously retained prefix bytes match the full archive. The one absent redundant raw ZIP copy of the hidden workflow is explicitly recorded; its full original bytes are present in the nested sources archive. No model or compiler was rerun. See `validation/linux-percpu-counter-fold-original-compile-ci-50045197076/root-complete-archive-review.json`.

**The original98 stack restoration and one-Analyzer execution path is reviewed and activated.** The exact `493c2595` restorer and `15958183` collector use the completed original Inspector custody, restore126 inputs, and retain the original absolute disassembly path. Independent and ROOT reviews cover all36 fixed source roles, complete source inverses and the241-path physical layout. The original65,536-byte boot budget,262,144-byte Analyzer ceiling,600-second child timeout and global128MiB gate are unchanged. All source checkout, original ZIP, setup records, restored files and output copies count toward that gate. Actual restoration, decoded output and component stack bounds are pending the newly enabled one-shot CI; source review is not a measured stack result.

**hweight now passes original HIA compilation, fixed SMT and finite native LP64 ABI validation.** Actual run `50141089579` produced14 UNSAT and4 SAT controls, two complete equal4,720-byte objects from the unchanged original58c compiler, and1,945,808 HIA calls checked against7,783,232 original Linux C reference calls. ROOT independently verified all243 ZIP files, all223 raw files, all9 complete gzip/USTAR layers, all76 frozen source inputs, the original command records and full environment equality. An independent integer bit-count calculation over593,376 u32 and165,680 u64 cases reproduces checksum `9ddbe7f64e74b026`. Full original evidence and the independent result review are preserved under `validation/linux-sw-hweight-integrated-ci-50141089579/`. The earlier P64 UNKNOWN is retained; ILP32 native ABI, universal compiler correctness and live kernel runtime remain separate gates.

**COMPARE arithmetic results are now independently qualified.** Corrected run `50135216510` completed successfully. Full saved-data verification covers all96 ZIP files, all94 archived members,27 frozen source inputs,18 original process start/result pairs, both solver streams (13 UNSAT and4 SAT controls each), and four compiler variants with18 diagnostic cases each. An independent integer oracle matches every reported result field, and the complete6,935,867-byte before/after environment records are equal. The original archive, process streams, independent reader, result review and prior failure are preserved under `validation/linux-percpu-counter-compare-arithmetic-ci-50135216510/`. This closes the conditional fixed-bitvector and finite C arithmetic gate; native HIA caller execution and live MM integration remain separate obligations.

**The hweight P64 execution-input correction is reviewed and activated.** `315f03a2` retains the original HIA source qualification, original SMT source, all eighteen queries, strict result reader, two original58c compiler calls and native ABI harness. It selects the independently proved balanced `bits64` expression `81a29688` for execution. Mathematical, independent integration and ROOT reviews are saved; all74 fixed inputs and the76-source/223-raw/243-physical layout are byte-bound. The original `50124978681` UNKNOWN and full failure receipt remain preserved. Actual corrected solver/compiler/native results are pending; all original time, memory, archive and log limits remain unchanged.

**Original Inspector data custody is complete; the original98 stack source is now bound.** The exact original run `50114185774` artifact contains 58 regular ZIP files and 56 original archived files. All whole-file identities, ZIP CRCs, gzip CRC/ISIZE, archive modes and complete USTAR trailer passed against the original bytes. The four data-verification functions from corrected source `d4a8bd67` completed on the preserved artifact without running Inspector, objdump, Analyzer, HIA or native code. The original failed recovery remains recorded. See `validation/combined-outline-original98-inspector-ci-50114185774/root-original-data-custody.json`.

Bound stack source `675627d9` now has independent and ROOT review. Its eleven identity assignments and explanatory docstring preserve all twelve original functions and the 47,671-byte module suffix. The exact126 input identities total 47,577,279 bytes; the original 65,536-byte boot budget, absolute inspection path and Analyzer policy are unchanged. Physical restoration and a new Analyzer result remain pending. COMPARE arithmetic run `50135216510` is officially successful; independent numeric/environment qualification is in progress.

**COMPARE arithmetic correction activated; GCD and integer-power compiler observers reviewed.** GCC keeps its original arguments; Clang omits the unsupported `-fno-trapv` while retaining explicit wrapping and disabled default configuration. Failed compilation may leave only one of four explicitly known empty product directories; all original file, hash, mode and size checks remain. The corrected campaign has passed independent and root source review and is now enabled for actual execution. `gcd` and `int_pow` have independently reviewed observers bound to their real source reviews, retaining two original 120-second compiler calls each; their compilation and native results are still pending.

Actual hweight run `50124978681` stopped at the SMT gate: `P64_bit_sum` returned `unknown`, the other thirteen positive obligations returned UNSAT and all four negative controls returned SAT. Its original 875-byte stdout and empty stderr are preserved; no new HIA object or native hweight result is claimed. The original98 Inspector artifact was separately recovered with 58 actual ZIP members; the recovery consumer's prior 65-member assumption is being corrected before its final custody and stack gates.

**GCD and integer-power packages added; actual arithmetic failure preserved.** The LP64 `gcd` implementation now has a complete all-input proof and independent source review. The new `int_pow(u64,u32)` source preserves Linux's binary exponentiation and defined modulo-2^64 products, with a full-domain proof and at most 32 rounds. The `int_sqrt` source and original-compiler observer have both passed independent static review. Compiler, solver and native results for these new sources remain pending. The original98 stack consumer is also written with its three qualification gates unset and the original 64 KiB stack budget.

**Original COMPARE object qualified; hweight integrated validation activated.** Original compiler run `50117654393` at `de964370` completed successfully. All ten complete log exports were recovered, including two identical 7,824-byte objects and empty error streams; independent byte inspection checked the full canonical ELF, 6,302-byte text and 672-byte ABI metadata. Full original ZIP and remaining nested archive recovery stay pending. The four Linux software `hweight` exports now have an independently reviewed integrated validation workflow: two original compiler calls, fourteen universal counterexample queries plus four negative controls, and finite native C calls compared with independent bit loops and unchanged Linux reference branches. The separate COMPARE arithmetic run `50123595846` failed because Clang19 rejects `-fno-trapv`. Its complete original ZIP was recovered and every member CRC checked; both solvers' 13 UNSAT plus four SAT responses and GCC O0/O2's equal 18-case outputs were preserved. Clang validation and the final environment check remain incomplete; the flag and failure-export fixes are now reviewed and activated; corrected actual results remain pending.

COMPARE now has a separately reviewed arithmetic validation workflow. The unchanged conditional all-input proof and original Linux `abs` fixture are checked by two solvers and GCC14/Clang19 at O0/O2: each solver must return 13 named UNSAT obligations and four SAT controls, and each finite C run must preserve all 18 diagnostic rows. The active workflow measures actual tool/dependency hashes before and after its 18 direct processes and preserves complete source, streams, intermediates and outputs. Activation does not assert an observed solver or native result. See [the proof](linux-percpu-counter-compare-conditional-arithmetic.md), [method](linux-percpu-counter-compare-arithmetic-ci.md), and [complete root source review](../validation/linux-percpu-counter-compare-arithmetic-ci-source-8180/root-source-review.json).

The original READ, ADD and SUM ordinary HIA objects now have complete selected byte delivery and independent canonical ELF readback. Existing run `50114185636` recovered the earlier successful compiler artifacts without a new compiler call. The complete 74/87/89-member original objects archives (250 members, 20,471,786 payload bytes), both exact stdout streams and empty stderr streams were checked. Object sizes are 5,000 / 8,112 / 6,704 bytes; each has two exports, 672 complete ABI metadata bytes, effects14/contract1 and zero external relocation records. See [the complete review](../validation/existing-percpu-objects-recovery-50114185636/root-independent-object-review.json). Live capture/locking/IRQ integration, native behavioral testing and the unselected original ZIP member/other-archive checks remain separate obligations.

Four Linux software hweight functions now have HIA scalar implementations with the original exported names: `__sw_hweight8`, `__sw_hweight16`, `__sw_hweight32`, and `__sw_hweight64`. The fixed x86_64 LP64 ABI, all-input unsigned arithmetic derivation, 18 frozen SMT counterexample/control queries and all 1,312 predicted metadata bytes have independent source reviews. The original two-call 58c compiler observer is bound to the actual source review; its 43-file toolchain, 120-second call bounds and existing graph effect gate are unchanged. Original compilation, solver results and native C ABI tests remain pending. See [the implementation](../src/linux_sw_hweight.hepta.in), [proof](linux-sw-hweight-proof.md), [ABI](../compatibility/linux-sw-hweight-abi.json), and [bound observer review](../validation/linux-sw-hweight-compile-bound-8180/independent-review.json).

**COMPARE's observed pre-child source-interface failure is corrected and reactivated.** Original run50107915428/job154496815514 at047a failed with `KeyError: bytes` because its saved-review workflow field described behavior, while the complete workflow identity was in the original source-readback list. The actual traceback and unchanged code place failure before output creation, the restorer and the compiler observer: original compiler starts were0 and the official artifact count was0. All four original API/log files and a root failure observation are retained. Revised collector `a46110a` requires the saved catalog identity and exactly one complete workflow identity row; its25 other definitions and all original child/tool/ABI/limit gates are unchanged. Independent review `f6ef4bb` checked211 original JSON references,155 aligned field/value checks and29 original downstream scope fields. Workflow `55998c7` also retains hidden input snapshots in the full artifact. The88 source paths now total20,792,199 bytes;249 known files total41,878,306 bytes, with all17 output identities still unobserved. This corrective push activates the reviewed pair for the still-unobserved original two-call compilation. Prior failure remains failure; the fresh compile/object result remains pending. Original98 inspector50114185774 and the3-case existing-object recovery50114185636 are already activated separately. Full Linux acceptance remains **HOLD**.

**Original98 disassembly and existing per-CPU object recovery are activated for one reviewed CI attempt.** The exact unchanged inspector `e60564` now has an independently reviewed collector/workflow (`fc44421` / `1dd3fb1`) and the original396,336-byte `96afb` objdump in Git. Its next run must match the pinned Debian environment, invoke that original tool once under60seconds, and retain every byte of all8 inspector outputs within the existing96-file/64MiB/128MiB/24MiB limits. Root independently checked all18 runtime source files (4,334,757 bytes), both complete binary inputs, the full source inverses and the56/58-file archive/physical layout. Actual inspection and subsequent65,536-byte stack qualification remain pending. A separate reviewed3-case data-only workflow (`ed345ed` / `a0c701f`) reads the already successful READ50072152146, ADD50066430049 and SUM50094561070 artifacts. Each case checks its complete original ZIP size/SHA, all74/87/89 original objects-archive members, both original compiler stdout streams and the original source/ABI; it invokes no compiler, linker or model. All3 cases have independent13-source/28-packet/31-physical-file budgets and bounded complete exports. The old ADD timeout and unknown launches remain recorded. See [inspector CI](combined-outline-original98-inspector-ci.md) and [existing object recovery](existing-percpu-objects-data-recovery.md). COMPARE run50107915428 remains queued at the last official API read; no new result is inferred from activation. Full Linux acceptance remains **HOLD**.

The COMPARE original two-call compiler CI is now independently and root reviewed and activated from exact source `1bfefd79c0a27b2824ed9f048520ad9ef9349a52` and workflow `558aca8dee70517842b04e030f44805540932771`. Root review `c91b9779b9ec37d238225712b76316740020dc5f` and independent review `8732de417e1ba78f889399ba1ebba29500b308c2` cover all 88 source inputs, the complete 266-file conditional layout and the corrected output directory. The original two compiler calls keep their 120-second limit. Successful logs additionally retain the actual object and both original compiler streams under the unchanged aggregate cap; the complete artifact remains required. Actual CI status, object bytes and ELF qualification are still pending at activation.

The original inspector tool is now directly recovered from Git and identified from its complete ELF bytes as Debian `binutils 2.44-3` (396,336 bytes; SHA-256 `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`). Root independently reproduced its dependency and GNU build-id metadata. ADD ZIP recovery retains four actual successful one-MiB segment receipts, yielding 47,185,920 verified-prefix-plus-reported-segment bytes; the next launch remains unknown and the whole ZIP remains unassembled. A data-only GitHub-runner recovery path is being prepared for the existing successful READ/ADD/SUM artifacts. The COMPARE CI review also caught and corrected a mismatched workflow output directory before activation; the revised source now includes bounded exports of the actual object and both compiler streams for prompt byte-level validation.

The original 98-object `objdump` observer is now bound to the fully reviewed current image, graph receipt, independent image review and two replacement objects. Six exact text changes preserve all four original definitions and the complete 8,285-byte definition suffix, including the original tool path, tool hash, 60-second process bound and failure handling. Root source review is `fa3fce0f87e793d0f4a38ae9bfd078ff8075c120`. The archived 396,336-byte original tool has been recovered to a non-executable Git asset for binary readback. Its next isolated runtime dependencies and the actual current-image observation remain pending; the original stack Analyzer has not yet produced a current-image result and the boot-stack limit remains 65,536 bytes.

The COMPARE original compiler observer now has complete independent and root binding review: the single qualification-literal replacement preserves all 16 definitions, all 43 fixed input roles were read in full, and all 31 selected original model/saved-review files (4,230,178 bytes) match their raw bytes. The frozen bound source is `b9bcbdd587fa7c3173cb33fd37628b9264390ea3`, with independent review `19d5ccb9714d3bd37e4bb53cc205875229905446` and root review `bb31258d1a72f9e39fe9ffe0e829e4b45d0979d3`. Its separate compiler CI remains under source review; no new compiler result is claimed here. The previously qualified 98-object graph image also passes direct whole-binary Git readback at commit `1dfa45be5b52a214faa5920f47d31a90d63c5d81` (2,583,256 bytes, SHA-256 `9ffcb0e4cfac5411724bf8b1d44b92915798340550d182a6264526ae7e0850df`). Actual current-image stack measurement and live Linux integration remain open.

The actual original98 image now has [independent byte review](../validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json) and a [separate root recomputation](../validation/combined-outline-original98-link-ci-50078267297/root-image-review.json). Both checked all 98 objects, 109 exports, 93 imports and 130 CALLs, the entire 2,501,746-byte text, four metadata sections, 111 original input roles and both retired objects. The original 2,583,256-byte ELF is retained at [analysis.elf](../validation/combined-outline-original98-link-ci-50078267297/original-image/analysis.elf). It is an inactive analysis image; current-image disassembly and stack qualification are the next dependencies. The earlier 82,432-byte stack finding belongs to the prior96 image and is preserved.

The [SUM original compiler observation](../validation/linux-percpu-counter-sum-original-compile-ci-50094561070/root-observation.json) now records official success and two identical reported objects; its full artifact and direct object qualification remain pending. [COMPARE's published gzip readback](../validation/linux-percpu-counter-compare-saved-review-ci-50082545310/published-binary-readback.json) closes the separate direct-binary retention step for the qualified saved-data review.

The corrected add_batch original-compiler CI [completed successfully](../validation/linux-percpu-counter-add-batch-original-compile-ci-50066430049/root-log-observation.json): all 11 official steps passed and all five original log-exported files were recovered without alteration. Its two original compiler calls reported identical 8,112-byte outputs; complete artifact and direct object-byte review are still pending. FOLD's verified original-gzip prefix now reaches 2,533,376 of 18,408,147 bytes, with the subsequent SSH read failure retained.

The [FOLD original compiler result](../validation/linux-percpu-counter-fold-original-compile-ci-50045197076/CURRENT.md) now has a complete preserved 4,648-byte ELF and independent/root data reviews. Both original compiler calls returned the same object; all eight ELF sections, the single effects14 export and the complete 258-file original identity/mode map match. All 83 source inputs were rehashed. The already-read artifact's segmented Git transport remains partial at 2,304,000 of 18,408,147 compressed bytes; no runtime or stack acceptance is asserted.

The [read original-compiler collector](linux-percpu-counter-read-compile-ci.md) is activated after independent and root source review of all 78 fixed inputs. A context-bounded correction restores the unchanged original compiler length of 810,457 bytes; the unexecuted erroneous draft is retained as history. The exact READ seven-field saved-review mapping is preserved. The two original compiler calls and complete 235-file artifact custody remain pending; READ_ONCE capture, caller selection and live counter updates remain open.

The [sum independent saved-data CI](linux-percpu-counter-sum-saved-review-ci.md) is now activated with the exact bound reviewer, collector and workflow. Independent and root source checks cover all44 whole inputs, the unchanged original process/limits and the51-member output contract. Its single child will recompute the retained2034 records and4068 ledger events using the reviewed saved-data reader; the actual result is pending. The compare model's two compressed binary artifacts have also passed full reads from exact published commit efb5fb917cffcaa57c24640d20aeb6e596b064c7.

The [complete compare original-model result](../validation/linux-percpu-counter-compare-source-model-ci-50062842565/README.md) now passes root custody:2207 ordinary returns plus6 separate pre-entry refusals,all64 archive files,2213 original trace rows and4426 ledger events. All8840 complete before/after guarded allocations were byte-checked against the retained index and plan. The original driver ran once for3.171716 seconds. A separate saved-data arithmetic review and original compilation remain pending; route1 still requires an authentic precise-sum fallback.

The add_batch compile collector now has a [reviewed restoration-schema correction](../validation/linux-percpu-counter-add-batch-compile-ci-mapping-fix-8180/root-integration-review.json). Its first CI attempt50059404526 failed before output creation or either compiler because one expected saved-review row contained an extra field absent from the frozen original contract. The32-byte correction preserves exact whole-row equality, all28 model rows and the original compiler/limits; the complete failed log and API records remain retained. A new source revision will run the unchanged two-call observer.

The [98-object graph binding](disk-init-combined-outline-vm-account-actual-binding.md) now pins the complete original FOUR compiler report, independent ELF review and both real replacement objects. Root verified all five literal changes, the unchanged original graph functions and the111-path restoration contract. The [stack consumer](disk-init-combined-outline-vm-account-sharded-stack.md) now accepts the exact sharded producer schema and checks its three source copies and six receipts; all11 future-result pins remain pending. The original linker, image review, objdump and stack analysis still must produce their actual results.

The [counter-sum saved-data binding](linux-percpu-counter-sum-saved-review-binding.md) now fixes the completed original run, all66 member identities and all2034 records. One actual-evidence literal and its header note changed; all37 complete functions remain identical to the reviewed reader. Root independent review checks all38 future inputs and the complete original statistics against the retained raw reports. The separate saved-data CI still has to produce its actual result.

The [counter-sum saved-data reviewer](linux-percpu-counter-sum-saved-data-review.md) now has independent and root source review. It checks the retained original records using an independent signed64-plus-signed32 integer sum, one final modulo64 result and final-only positive clamp. The original66-member archive, full guarded allocations, ordered byte access and4068-event attempt ledger stay intact. Actual evidence binding and the saved-data run are the next steps; the HIA source model is not rerun by this reader.

The [four-original-compiler results](../validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/README.md) now include the complete41,088-byte ordinary object and199,848-byte VM object. Each original compiler produced two identical outputs. Independent byte review checks the complete ELF layout and VM seven-export/eleven-import/nineteen-CALL contract. Root custody verifies all1,020 original ZIP members and18 nested archives, recovering987 canonical files plus16 same-byte role aliases. The actual98-object link and five-root stack result remain the next gates.

The [counter-compare campaign](linux-percpu-counter-compare-source-model.md) now has independent and root source review. It fixes the original17640 model and25 complete inputs, preserves19 original definitions and adds independent signed-integer checks for strict rough thresholds, wrapped unsigned32 products, full64-bit exact ordering and the required precise-sum fallback. Its2207 ordinary cases and6 alias cases are an unexecuted finite plan; actual model results remain pending the separately reviewed CI.

The [counter-add-batch compiler CI](linux-percpu-counter-add-batch-compile-ci.md) now runs the reviewed original two-call compiler observer on this development branch. Independent and root review cover all87 fixed inputs,29 preserved evidence files,49 restored toolchain files and the complete261-file conditional output layout. The existing compiler, four-word ABI, effects14 and archive/process limits are unchanged. Actual object bytes and complete artifact custody remain pending the new run. The two original sum-model gzip files also have complete direct binary readback at their published commit.

The [counter-read compiler binding](linux-percpu-counter-read-compile-binding.md) now fixes the original1080-return model and complete1086-record saved-data review. Independent and root review check the one changed prerequisite literal,16 unchanged definitions,34 original source inputs and all25 restored files. The saved-review gzip has also been read directly from its exact published Git commit. The original two-compiler collector is the next execution step; no new read object is claimed.

The [98-object static-link source](disk-init-combined-outline-vm-account-analysis.md) now accepts the exact sharded original-compiler report interface and checks its three saved source copies and six prerequisite receipts. Three whole-file inverse patches, nine unchanged definitions and the complete original downstream linking checks pass independent and root review. Actual object identities and their independent output review remain unbound until complete artifact recovery.

The [new HIA counter comparison](linux-percpu-counter-compare.md) now implements separate rough-plan and exact signed64 comparison entries. Its planner preserves the pinned unsigned32 batch/CPU multiplication and strict threshold; a fallback requests an authentic precise sum. Independent peer review accepts all14 frozen references, the original2403-byte helpers and both ABI entries. The corrected source package and metadata have full-byte readbacks. Original model/compiler results and live caller binding remain pending.

The [captured-sum original-model driver](linux-percpu-counter-sum-source-model.md) now has independent and root source review of all25 frozen inputs and the original17640 loader. The finite2028ordinary/six-alias plan and exact receipt formulas fit the existing model and raw-record limits; its [complete original run](../validation/linux-percpu-counter-sum-source-model-ci-50045657577/README.md) now has2028 ordinary returns,six distinct pre-entry refusals and full66-member custody. Independent saved-data numerical review and original compilation remain pending.

The [independent add_batch saved-data result](../validation/linux-percpu-counter-add-batch-saved-review-ci-50033147522/README.md) now qualifies all2764 ordinary records and six pre-entry alias records. Root custody checks all46 members, every39 original input and the complete2770-row checked transcript; no new HIA or compiler execution occurs in that review. The [original two-compiler observer](linux-percpu-counter-add-batch-original-compile.md) now has independent and root source review of43 fixed inputs and87 prospective outputs; its [actual binding](linux-percpu-counter-add-batch-compile-binding.md) now passes independent and root review ofone literal,16 unchanged definitions and29 original evidence paths. The collector and actual compilation remain pending.

The four-compiler observer now has [root-reviewed real prerequisites](../validation/disk-init-stack-decomposed-sharded-bound-compile-8180/root-source-review.json): the original six receipts,171 shard files, three unchanged union artifacts and two author receipts form176 evidence paths. The sole prerequisite-hash substitution preserves the complete original observer. Its [single four-original-compiler CI](disk-init-stack-decomposed-sharded-original-compile-ci.md) is now activated after complete independent/root source review. The129 input roles and987 canonical output files preserve1003 logical roles in18 groups with the same global128MiB bound; actual compilation and complete external artifact custody remain pending.

The counter-read saved-data reader is now [bound to the original1080+6 result](../validation/linux-percpu-counter-read-saved-review-bound-50028407932/README.md). Its independent baseline source review and root one-literal binding review preserve37 definitions and29 exact readonly inputs. The [single saved-data CI](linux-percpu-counter-read-saved-review-ci.md) is now activated with all35 source/evidence inputs and42 expected output members source-reviewed. Its [complete actual saved-data result](linux-percpu-counter-read-saved-review-ci-50042163283.md) now passes root custody:all42 members,1086 records and2172 original ledger events. Original compilation and live read/caller qualification remain pending.

The original fold-model CI [run50008073814](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50008073814) and the independent saved-data CI [run50025766557](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50025766557) now have complete original custody. They establish1793 ordinary returns, three alias refusals and1796 saved records. The [actual compiler binding](linux-percpu-counter-fold-bound-compilation.md) now passes root review, preserving16 definitions,40 fixed inputs and31 exact evidence paths. Its [original two-compiler CI](linux-percpu-counter-fold-original-compile-ci.md) is now activated after independent and root review of all83 fixed inputs,258 logical paths and18 outer members. Its actual compiler result remains pending.

The [actual-bound batch compiler adapter](linux-vm-committed-as-batch-original-compile-bound.md) now freezes the original 2,283 model returns and three alias refusals together with the independent 2,286-record saved-data review. Root review verifies the sole prerequisite-hash substitution, all 16 unchanged complete functions, 28 fixed source files and the complete 23-file evidence-root mapping. The original unbound observer remains intact. Its [actual successful original compiler result](../validation/linux-vm-committed-as-batch-original-compile-ci-50023838996/README.md) now has full external custody:both unchanged original calls produce the same6992-byte object, with5866 text bytes,352 metadata bytes and no external relocations. All304 ZIP members and217 logical originals are checked; no emitted subject was executed. The [inactive compiler transport design](linux-vm-batch-compile-transport-design.md) explains the retained policy log-export failure and a future artifact-based delivery contract; no collector, workflow, limit or original failure verdict is changed by that design.

| Component | Contract | Successful original compile CI |
| --- | --- | --- |
| [Data limit](linux-data-rlimit.md) | Five u64 inputs; Linux wrapping arithmetic, infinity case and ENOSPC result | [49786304272](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304272) |
| [mmap hint](linux-mmap-hint.md) | Page-floor hint and minimum-address rounding | [49786304047](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304047) |
| [brk preflight](linux-brk-preflight.md) | Raw minimum first, then raw data-limit check | [49786304151](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304151) |
| [ELF accounting](disk-init-elf-accounting.md) | Bounded image to 48-byte accounting record | [49786304036](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49786304036) |
| [Data-limit snapshot](disk-init-data-rlimit-snapshot.md) | Validated brk64 and limits16 to record104, capture before publication | [49788236988](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49788236988) |
| [Future mlock](linux-mlock-future.md) | Five u64 inputs; strict fact encodings and original page-count arithmetic | [49789504048](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49789504048) |
| [MM-policy payload](disk-init-mm-policy-payload.md) | Complete ELF and observations144 to payload192; capture and validation before publication | [49914605125](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49914605125) |
| [Live-child MM-policy lifecycle](task-mm-policy-lifetime.md) | Three exports; init, full-record replacement, retained invalidation of record352 | [49916548732](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49916548732) |

The first four runs bind source `21825192`; the last two bind `ebf9bf0a` and `5498375d`. These jobs compile original source and inspect objects without entering the emitted subjects. The first three scalar components also have finite, exact-object machine relations at `ca1ff26`. Component stack and mlock relation records have their own checker/report identities and scope.

The payload and lifecycle jobs bind `522a4f3f` and `8771a7a4`, respectively. Their complete original objects match the independently retained local objects. The full CI archives, 2,651 and 2,652 regular members respectively, have complete independent byte/hash readbacks under their [payload](../validation/mm-policy-payload-8180-20261216/compile-ci/) and [lifecycle](../validation/task-mm-policy-lifetime-8180-20261216/compile-ci/) evidence directories. These jobs qualify compilation and static binding, with zero subject, library, prelink or guest entries.

The [source model](mm-policy-source-model.md) has 575 snapshot and 1,478 payload PASS cases; the [lifecycle campaign](task-mm-policy-lifetime-source-model.md) has 2,532 calls in complete PASS receipts, including 17 persistent-storage steps and six explicit identity refusals. Source interpretation does not qualify machine execution. The [payload stack analysis](mm-policy-payload-stack.md) covers all 34,939 original text bytes while distinguishing the public closure from the private formatter; the public incoming-inclusive bound is 11,696 bytes and the unchanged capacity policy requires 39,184 component-only bytes.

## Shared-VM and initial-task migration components

The COMPARE saved-data result is now fully retained and root-qualified from successful run50082545310:50 original archive members,37 source files and6 complete evidence inputs,2,207 ordinary records,six pre-entry aliases and4,426 ordered original ledger events. Its one original saved-data child exited0 in0.565116seconds. All2,213 checked-row identities,complete statistics and original64-member model envelope match. No HIA model or compiler was rerun. The original98 artifact data reader also has a reviewed correction for the actual579-file ZIP prefix; the earlier root-path failure remains preserved, and corrected inner recovery is a separate pending attempt.

The SUM original two-call compiler workflow is now activated on this development branch after independent and root source review. All87 source paths, the complete original262-member tool archive and698 logical source records,32 exact evidence files and the full266-path prospective output layout are bound. The original810,457-byte views compiler and both120-second compiler-call limits remain fixed. A successful new run, whole object and complete artifact readback remain pending. The COMPARE original two-call observer also passed full source review with43 fixed paths and an unchanged unbound prerequisite gate; its actual saved-data result will be bound separately.

The original98-link artifact recovery now has independent and root source review of its two exact data readers. It binds the successful run50078267297 and25,671,912-byte ZIP, preserves all49 outer and246 nested original members plus their raw/packing copies, and saves the2,583,256-byte image as inert data for later independent review. Its actual download and image qualification remain pending. ADD's first remaining range launch returned `launch_unknown`; its original start and failed same-job state lookup are preserved. No subsequent range or assembly is treated as successful.

**ADD prefix verified; renewable range transport reviewed.** The one prefix-copy job completed with exit0 and complete durable output. Its42,991,616-byte source and copy have identical SHA256 and Git identity; the original timed-out file remains read-only. The connector's short-lived URLs can return a different file identifier on refresh. The reviewed17540 data helper therefore binds each actual returned identifier through a strict seven-field raw descriptor, while keeping the original run,artifact,size/SHA256,prefix,20 byte ranges and every resource limit fixed. Requests and segment reports retain that exact non-URL descriptor; wholeZIP SHA256 is mandatory after assembly. The earlier fixed-transfer proposal expired before any fetch and remains preserved as unexecuted history. Root review `e3dce9e1eee62c354afbc8336b73a0451c9f0424` permits the remaining conditional data sequence; complete artifact and object review are still pending.

**SUM original-compiler input binding reviewed.** The two-call observer source and its one-literal binding are now retained with independent and root reviews. Root reread all42 fixed source roles (41 unique blobs;1,620,134 bytes), reproduced the complete five-patch READ-to-SUM source inverse, and verified all16 bound definitions unchanged. Both complete original evidence archives (66 model members and51 saved-review members) were read through CRC/ISIZE and full member identities/modes; the exact31 model files plus one saved-review report total5,044,288 bytes. They bind the actual2,028 ordinary results plus6 pre-entry refusals and2,034 saved records/4,068 ledger events. The original1c restorer,43-file views toolchain and58c compiler remain; two120-second original compilations and89 retained output files are prospective pending the CI collector. See `validation/linux-percpu-counter-sum-compile-source-8180/root-source-review.json` and `validation/linux-percpu-counter-sum-compile-bound-8180/root-source-review.json`. Full Linux and live capture/publication remain HOLD.

**ADD artifact continuation source reviewed.** The original download reached42,991,616 of63,478,593 bytes before its unchanged600-second timeout (exit124); its19 original records and partial-file hash are preserved in `validation/linux-percpu-counter-add-batch-original-compile-ci-50066430049/recovery-attempt-01/`. The reviewed data helper copies that prefix into a fresh directory and defines20 exact missing intervals with one HTTP request and a60-second hard/network deadline each. Its range tree retains a96-file/128MiB total gate. WholeZIP identity must match the original API before the offline adapter and unchanged inner reader run. The offline adapter preserves the original4,338-byte ZIP validation/report tail. Root source review `8f0858937d219899b7385619e3d97b9506b9ffd3` qualifies this data continuation; actual range, ZIP and object results remain pending. Original compiler/model success is unchanged.

**Original graph and READ compilation results retained.** Original98 graph CI [50078267297](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50078267297) and READ original-compiler CI [50072152146](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50072152146) completed successfully. The complete original logs, three API records per run and respectively six/five unmodified log exports are preserved under `validation/combined-outline-original98-link-ci-50078267297/` and `validation/linux-percpu-counter-read-original-compile-ci-50072152146/`. Root read back every retained raw byte and all253/92 export parts. The graph reports one original static link of98 objects,109 exports,93 imports and130 CALL relocations; READ reports two identical5,000-byte outputs from the original58c compiler. The25,671,912-byte graph ZIP and43,031,804-byte READ ZIP still require complete artifact readback. Their original image/object reports remain observations until that readback and independent byte review; the11 stack bindings remain unset and full Linux acceptance remains HOLD.


[COMPARE saved-data CI](linux-percpu-counter-compare-saved-review-ci.md) now has [root qualification](../validation/linux-percpu-counter-compare-saved-review-ci-8180/root-source-review.json) and exact active aliases. All 43 runtime inputs were read in full; the prospective 50-member layout preserves original receipts and both child outputs under unchanged limits. This is a new saved-data attempt, with no new HIA model call. The resulting numerical report and complete original archive must still be recovered and reviewed.


[SUM saved-data review](linux-percpu-counter-sum-saved-original-result.md) has an actual successful one-child result with complete [51-member custody](../validation/linux-percpu-counter-sum-saved-review-ci-50069147785/root-custody-review.json). All 2,034 checked records match original row identities and finite inventory, and all 4,068 ledger events retain order and refusal semantics. This supplies the saved-data prerequisite for original machine compilation. The signed-C-overflow, live capture, CPU mask, synchronization, caller and runtime requirements remain open.


[COMPARE saved-data review](linux-percpu-counter-compare-saved-review.md) is source-qualified and bound to the complete original run `50062842565`. The [root source review](../validation/linux-percpu-counter-compare-saved-review-8180/root-source-review.json) and [root binding review](../validation/linux-percpu-counter-compare-saved-bound-8180/root-binding-review.json) preserve all 37 reader definitions across the one-literal binding and confirm 36 runtime input roles, 3,859,871 bytes. The original 2,207 ordinary records, six pre-entry refusals and 4,426 ledger events are fixed for the next saved-data-only CI; no actual saved numerical PASS is claimed here. The full ten-key statistics container, raw reports and transcript bytes remain intact.


The [original98 link stage](../docs/disk-init-combined-outline-original98-link-ci.md) has passed [root source review](../validation/combined-outline-original98-link-ci-source-8180/root-source-review.json) and is activated only on `codex/hia-shared-vm-8180`. Its original 111 runtime roles and complete old archive were checked as data. It will run the unchanged bound graph and one original linker; a successful new image and independent byte review are required before the separately frozen inspector and stack observer can be bound. The planned 49-member outer archive preserves 281 logical original files and retains all 246 packing copies within the original global byte cap. Actual new image and stack results remain pending.

The newer source line provides an independent initial-task owner for PID/TGID 1
and PPID 0, while leaving the live-child lifecycle contract unchanged. Its
[ordinary-buffer source model](disk-init-task-owner-source-model.md) has 3,377
attempts: 3,374 completed HIA source calls and three pre-entry alias refusals.
The [readonly callback guard](disk-init-task-owner-guard.md) has 277 completed
source calls and no stores. Guard success checks the supplied owner/frame/RSP
relations under its stated caller assumptions; it does not authenticate the
record's origin.

The [owner](disk-init-task-owner-compile.md) and
[guard](disk-init-task-owner-guard-compile.md) each have two identical original
compiler outputs and one static link. The [startup coordinator](disk-init-task-owner-start-compilation.md)
also has two original compiler outputs and a closed four-object static link.
It performs readonly preflight, ends its temporary borrows, calls the original
context provider, tests the complete u64 result and publishes owner metadata
only after zero. The [component stack results](disk-init-task-owner-component-stack.md)
require 27,376 bytes for owner-start and 19,360 for guard under the unchanged
policy. Actual storage, caller and task/MM lifetime binding remain open.

The [shared-VM seed source model](disk-init-shared-vm-seed-source-model.md)
completed 2,483 HIA calls plus three pre-entry alias refusals. Its 105 successes
each write exactly 120 bytes in the declared intervals, with magic published
last; all ordinary refusals perform zero stores. An interrupted first campaign
is retained separately and receives no complete-campaign qualification.
The seed must receive the actual immutable ELF prefix after successful loader
alias retirement and a separately authenticated absolute address ceiling. Its
configuration writes do not initialize live PMM/book/brk/publication ownership.

The [new frame sources](disk-init-shared-frames.md) preserve the stable public
init and usercopy names and compose shared anonymous/heap/usercopy providers.
Their [original objects](disk-init-shared-frame-compilation.md) retain all five
VM exports, two usercopy exports, 37 metadata records and 54 external CALLs.
The [candidate graph](disk-init-shared-frame-candidate-graph.md) closes 93 objects,
102 exports, 93 import records and 130 external CALLs. It retains 84 original
objects, replaces six old providers with nine v2 objects and deduplicates five
unchanged shared providers. The candidate excludes seed, task-owner and assembly
caller objects; its single static link is not an activated runtime.

The [eight component stack closures](disk-init-shared-frame-component-stack.md)
use the fixed original analyzer and policy. Stable usercopy requires 174,400
bytes of its 262,144-byte syscall capacity; anon-start requires 61,600 of 65,536
boot bytes. Those figures include the incoming CALL but exclude the actual
outer caller, exception/interrupt nesting and complete architectural entry.

## Brk data admission and the 94-object candidate

The [closed brk admission](disk-init-brk-data-admission.md) takes the unchanged
192-byte payload and complete 40,960-byte v2 context as readonly roots. It
checks the normalized syscall phase/number, complete brk state, mapping epoch,
anonymous/heap generations and active-page projection, then calls the original
raw minimum/data predicate. File-backed ELF end-data, ELF memory end and the
absolute virtual-address ceiling remain distinct fields.

The [ordinary source-model campaign](disk-init-brk-data-admission-source-model.md)
completed all 739 cases: 330 admissions, 246 minimum/data-limit refusals and
163 metadata, phase, number or stale-binding refusals. Every full allocation
and guard region remained unchanged; the source performed zero stores. Its
complete case stream retains the input bytes and original interpreter receipts.
The original successful driver/run and a later receipt-I/O-only correction are
separately identified; the correction did not rerun HIA cases.

The explicit composed entry, `native_disk_init_brk_data_syscall`, receives
policy192 plus mutable system65600. These roots must be disjoint, including
from its live stack. It returns the complete current break on a minimum/data
refusal without provider calls. Admission zero reaches the unchanged local
brk provider. All 71 original VM bodies and the old five exports remain intact;
removing the appended functions and new export recovers their complete source.

Both sources have [two identical original compiler outputs](disk-init-brk-data-original-objects.md).
The readonly object is 18,360 bytes with one export and zero external calls;
the composed object is 166,520 bytes with six exports, eleven imports and
nineteen external calls. The original source, full object layouts and metadata
have independent reviews and complete archived command streams.

The [94-object static graph](disk-init-brk-data-analysis.md) retains 92 exact
objects from the older 93-object graph, substitutes the new VM object and
adds the readonly admission object. Its
104 exports, 93 import records and 130 CALL relocations are fully bound. One
fixed original linker produced a 2,503,400-byte zero-entry analysis ELF. All
original code bytes, metadata and declared CALL operands were independently
checked. The old entry routes remain in the graph; graph closure alone does
not direct a syscall caller through the new admission entry.

The [new component stack analysis](disk-init-brk-data-component-stack.md)
uses the unchanged original Analyzer and three-times-plus-4,096 policy.
The readonly admission's incoming-inclusive bound is 8,384 bytes, requiring
29,248 bytes. The composed syscall's bound is 24,256 bytes, requiring 76,864
bytes. That component exceeds the 65,536-byte boot allocation by 11,328 bytes;
the 262,144-byte syscall capacity has 185,280 bytes of conditional policy
margin before any new caller debt or nesting is added.

The [original assembly-source caller analysis](disk-init-boot-caller-source-stack.md)
is separate from those new brk roots. Its 20 normal boot calls have zero caller
debt under balanced-return assumptions; the original anon-start component
therefore retains its 61,600-byte requirement. Its 3,936-byte policy margin
allows only 1,312 extra raw caller bytes under the original multiplier.
The existing stable-usercopy caller adds 224 bytes before its incoming CALL,
giving a conditional 175,072-byte requirement. Actual linked assembly,
descriptor/GS authority, interrupt nesting and architectural return remain
unqualified for the new candidate.

## Growth mlock and VMA limit predicates

The later [closed mlock admission](disk-init-brk-mlock-admission.md) extends the
same readonly policy192/context40960 contract with a supplied capability word.
It preserves all nine earlier data-admission functions and the exact original
mlock scalar body. Six original planner helpers are retained under a checked
read-only symbol/offset adaptation. All sixteen stored plan words must equal
their independent recomputation from the full request and current brk state;
the first mismatch returns status 138. Only growth decision 2 reaches the
lock predicate. The source checks the span in bytes at context offset 880,
the locked-page count at policy offset 176, and the soft memlock limit in bytes
at policy offset 128. It preserves the original modulo-u64 page addition.

The [complete source-model archive](disk-init-brk-mlock-admission-source-model.md)
records 2,474 completed calls, including all 739 earlier prefix fixtures, every
bit of all sixteen plan words, every one-to-64-page growth span, capability
encoding and wrapping boundaries, non-growth paths and seven readonly-alias
cases. It retains 222,258,329 decompressed transcript bytes, full input
allocations and original interpreter receipts. No stores, composed VM route
or provider was executed. The unchanged [independent reviewer](disk-init-brk-mlock-saved-model-review.md) subsequently
passed all 2,474 saved cases, binding the complete decompressed stream and
independently rebuilding the input bytes, integer expectations and operation
counts. It ran no HIA interpreter or emitted component. The original report and
archive remain byte-preserved. The retained observations include full before
bytes and after identity/equality checks, rather than a second complete
after-hex payload; ordered per-access journal hashes were preserved but not
recomputed. The unchanged reviewer also passed
[in the corrected Python 3.12 CI job](disk-init-brk-mlock-saved-model-ci.md) at
source `e950164`. Its complete 40-member original ZIP and all six raw log
exports were independently read and retained.

The [composed mlock source](disk-init-brk-mlock-vm-frame.md) retains all 81
previous VM functions and all nineteen closed-helper bodies. Its seventh
export, `native_disk_init_brk_mlock_syscall`, checks the data prefix, then
preserves the original provider guards and actual planning call. Full-u64
planner success and growth classification precede the mlock gate; the gate
precedes receipt-plan publication, preparation, staging, physical allocation
and final publication. Temporary views end within each block, preserving
the original borrow restrictions. Refusal may already have updated the
private plan and transaction receipt; it returns the complete old break
before downstream physical work.

The composed source has a static source review. A small
[CFG receipt-field correction](../validation/brk-mlock-vm-frame-source-8180/CFG-field-erratum.json)
preserves that original report and supplies the actual pre-growth block
inventory; the original field had contained identity-dictionary keys. This
does not change source bytes or establish execution. The earlier local
compiler dispatch lost its executor connection before returning any process
result and retains no compiler PASS credit. After executor recovery, the
unchanged observer completed [four actual original compiler calls](disk-init-brk-mlock-original-compile.md):
two identical outputs for each source. The closed object is 29,192 bytes;
the composed object is 200,440 bytes with all seven exports, eleven imports
and nineteen external CALL relocations. Independent byte review re-read 693
paths and checked both complete layouts and every metadata record. All original
43/555 toolchain files and output streams are archived.

The [96-object static image](disk-init-brk-mlock-analysis.md) now retains 93
objects from the 94-object graph, replaces only its VM frame with the mlock
version, and adds the closed mlock admission and `may_expand_vm` objects.
The original link produced a 2,570,128-byte zero-entry image with 107 unique
exports, 93 typed imports and 130 external CALLs. Independent review re-read
223 complete paths, reconstructed every linked text span and metadata section,
and resolved all original imports. The image is inactive. Its subsequent
[three-root stack analysis](disk-init-brk-mlock-component-stack.md) used the
unchanged original Analyzer and three-times-plus-4,096 rule. Incoming-inclusive
bounds are 9,600 bytes for admission, 26,112 for the composed syscall, and 2,704
for `may_expand_vm`; required capacities are 32,896, 82,432 and 12,208 bytes.
The composed entry exceeds the boot capacity by 16,896 bytes. Its standalone
syscall-capacity margin is 179,712 bytes before actual outer caller debt and
interrupt nesting. Independent saved-data review checked all 387,558 decoded
instruction byte spans, 213 local frames and 1,233 reached CALL equations.

The separate [`may_expand_vm` predicate](linux-may-expand-vm.md) reads a
64-byte observation containing total and data pages, requested pages, address
space and data limits, and strict data-mapping/ignore-limit Booleans. It
matches the pinned Linux numeric return order:

1. The wrapped total-page addition is compared with the floor-shifted
   RLIMIT_AS limit first.
2. A non-data mapping then passes.
3. Data growth within the soft limit passes; when that soft limit is zero,
   the original hard-limit exception is retained.
4. The remaining numeric decision uses the supplied ignore-limit Boolean.

Its [2,444-case source/trace review](linux-may-expand-vm.md) and
[two original compilations](linux-may-expand-vm-compile.md) are complete.
Both output files equal the 4,448-byte original object, with 3,339 text bytes,
one 352-byte metadata record and no imports or relocations. It is a numeric
predicate over supplied observations; the Linux one-time diagnostic side
effect, actual VMA classification/accounting producers, coherent MM ownership,
and a live mapping transaction remain open. Its component stack requirement is
12,208 bytes in the exact 96-object graph, with no actual outer caller included.
The existing 192-byte payload has not been enlarged or treated as if it
already contained these additional accounting facts.

The [mapping classifiers](linux-vm-mapping-class.md) provide the pinned
`is_data_mapping` and `is_exec_mapping` bit relations as separate HIA scalar
sources. Under the explicit x86-64 LP64 downward-stack profile, their masks are
266 and 262 and their required values are 2 and 4, respectively. Other flag
bits are ignored. Independent source review binds the original Linux helper
bodies and profile constants. A later Python 3.12 author write/check produced
the exact eight frozen generated files. Neither the source review nor author
execution claims HIA object compilation or live VMA provenance. The subsequent
four-call original compiler batch has [separate retained evidence](linux-vm-mapping-class-evidence-recovery.md).
Its full compact stdout survived the executor reset. Applying the original
receipt format recovered the exact earlier 117,340-byte report, including its
original SHA256 and Git identity. The two original object files remain
unavailable; no new compilation was substituted for those missing bytes.
Their HIALNK01 zero-effect scalar profile remains outside the views graph.

The two [VM accounting snapshots](linux-vm-stat-account-snapshots.md) now
supply the pinned `vm_stat_account` numeric transition for explicit disabled
and enabled x86 shadow-stack profiles. Each takes a read-only 48-byte observation
(total, exec, stack and data page counters, flags and signed-delta bits) and a
disjoint mutable 32-byte output. All six words are read before the four counter
writes. Total always updates modulo `2^64`; at most one category then updates,
in exec, stack, data priority. Exact shape failure performs zero content reads
or writes. The original borrow contract still requires disjoint argument roots.

The [actual source campaign](linux-vm-stat-account-source-model.md) completed
2,866 calls: 2,560 successes and 306 shape refusals. Eight separate overlapping
view checks refused before HIA entry. The full before/after records preserve
513,357 ordinary allocation bytes, including 290,405 guard bytes. A separate
[independent review](linux-vm-stat-account-saved-model-review.md) recomputed
all outputs from signed C arithmetic, all 80-event access digests per success,
function/block/branch observations, and the previous-output/next-input equality
for six eight-step sequences. It ran no new model cases. These source snapshots
do not authenticate live counters, choose the running configuration, implement
READ_ONCE/WRITE_ONCE, or publish a real VMA transaction.

The [original compiler qualification](linux-vm-stat-account-original-compile.md)
now contains both 7,096-byte HIALVW01 objects. Each unchanged source was compiled
twice with the original 58c29 views compiler; both complete output pairs matched.
An independent file-only review covered 197 paths, all 101 artifacts, the
47 source files, 43 toolchain files, complete ELF bytes and all four raw
stdout/stderr pairs. The parent immediately retained all 102 output files,
including the raw report, in a persistent directory. The complete 207-file
archive has 95 deduplicated regular members and three base64 parts. The
original borrow/effects contract remains unchanged. No object entry, linker,
source-model replay, provider, library or guest was executed by this batch.

The [frozen accounting graph adapter](disk-init-vm-account-analysis.md) now binds both actual accounting objects and all 96 retained inputs. Its source and the [five-root stack drafts](disk-init-vm-account-component-stack-draft.md) are reviewed; the fresh physical input check, original static link and five-root stack execution remain pending. The previous 96-object image is still the latest actual qualified static graph.

The [anonymous-map outline](disk-init-anon-map-outlined.md) now supplies a source candidate to reduce the largest measured provider frame. All 74 original blocks and five helpers remain byte-bound, with one redirected phase branch and three new private-call/entry blocks. The original file can be reconstructed exactly. Its eight extra opcode reads are explicit. The [original text-author check](../validation/anon-map-outlined-source-author-ci-49972354519/README.md) completed once with exit0; both independent data reviews checked the complete gzip and all ten original files. The [original source-model attempt](../validation/anon-map-outlined-model-timeout-49974611186/README.md) timed out at its unchanged 2,400-second limit; all 46 original files are preserved and independently checked. Its last complete progress line is 1,075 of 1,190 cases, and no final model report exists. The [three-shard workflow](disk-init-anon-map-outlined-shard-ci.md) has completed all 1,190 original cases in whole-history partitions of 398, 393 and 399, with 2,380 returns and six separate pre-entry refusals. The [complete original evidence](../validation/anon-map-outlined-source-shards-ci-49991223594/README.md) retains all 159 archived files with their actual modes; root byte-custody checks bind every source copy, raw report and full log export. The independently reviewed [whole-union saved-data checker](disk-init-anon-map-outlined-saved-shards-review.md) still needs its actual binding and numeric/access/history result. Original compiler and measured stack qualification follow that result. The other owner branches still require 76,480 component-only bytes, so this candidate alone cannot close the boot-stack blocker.

The [brk MLOCK frame decomposition](disk-init-brk-mlock-stack-vm-frame.md) now supplies a separately reviewed HIA source candidate for the owner-path debt. Its 23 private helpers preserve complete old block bodies; the independent inverse restores the original 44,718-byte entry. All other 91 functions, public metadata specification, 43 borrows/ends and original owner/admission/publication order remain unchanged. The 51 deleted parameters have no instruction, condition or return uses and forward only to other dead parameters. There are 115 definitions and 11 imports, within the unchanged VM compiler's 128-name capacity. This does not make the VM profile eligible for the ordinary17640 link-views model.

The [actual original author check](../validation/brk-mlock-stack-source-author-ci-49976542993/README.md) now has one successful CI invocation and complete original evidence. Independent review reconstructed all 24 archive members, checked 20 exact-commit source snapshots and confirmed the 11 author inputs and five unchanged products. This adds source reproduction evidence; the VM compiler and new stack result remain separate stages.

The predicted entry debt falls from 8,376 to 4,408 bytes. With all old child objects, the complete component policy still needs 74,224 bytes; the owner witness alone predicts 64,576. These are source-allocation calculations with no new native object or Analyzer result. The separately outlined anonymous-map provider and this VM source must each pass their own fixed original compiler gates, then be bound in one actual graph before any combined stack saving is accepted.

The [exact original linker dependency preflight](../validation/exact-original-linker-preflight-49981683749/README.md) has completed successfully: the unchanged readonly checker recorded nine ELF nodes and 17 dependency edges. The complete original report and all 11 log-exported files are retained; the outer artifact's inert library copies have not been independently recovered here. Actual loader resolution, linker invocation and the new 98-object graph remain pending. The ordinary anonymous-map model attempt failed and is undergoing complete original-evidence diagnosis.

## Semantics to preserve

The ELF file-backed and memory-backed endpoints differ. Its record is not an accepted process image or current break. The brk state's `resource_byte_limit` is an absolute virtual-address ceiling, distinct from Linux `RLIMIT_DATA`. Soft/hard resource limits are bytes; `locked_vm` is pages.

The snapshot validates inputs and captures all source words before writing its result, publishing magic last. That ordering alone does not make concurrently supplied buffers a coherent process snapshot. A supplied capability Boolean is not authenticated process authority.

The mlock primitive retains wrapping page addition and floor shifts, without introduced saturation, round-up, overflow refusal or infinity shortcut. Its ABI retains effects value 8. It does not change the shared zero-effect scalar compiler.

Raw minimum and data-limit checks precede alignment, same-page and shrink handling. Growth additionally needs placement and lock admission; the pinned Linux placement error precedes mlock admission.

## Current missing integration

The retained standalone shared-VM coordinator has ten imports. The composed
VM frame has eleven imports and the composed usercopy frame has nineteen.
The new explicit data-syscall entry now calls the raw minimum/data admission
before reaching `native_disk_init_brk_syscall -> bc_plan -> native_disk_init_brk_plan`.
The old brk entry still reaches that provider route directly. The separately
authored mlock entry adds the ordered growth gate and its seven-export VM
object now replaces the six-export object in the qualified 96-object static
graph. The active caller route remains separate. The active default VM frame still selects v1
`native_disk_init_anon_ownership`; the new candidate and its stable export
wrappers have not replaced that active graph.

Two concrete producer conflicts are now identified. The default frame bridge supplies PID/TID 1 and parent PID 0, while the unchanged task-terminal ledger requires a positive, distinct parent. The live-child lifecycle correctly refuses that init identity. The independent init-owner source and original compilation now exist; real context/allocation and lifetime binding remain open.

The default boot and anonymous publication still use `HKVMC001/HKVMR001`. Offsets 360/368/376 in the old publication are required-zero reserved words, not live v2 epoch/heap facts. Writing v2 values there makes old validators refuse. Default frame and user-copy consumers must migrate with their producer; assigning a new epoch alone does not establish a coherent v2 owner. The new payload observes supplied buffers, not a currently running process.

The next implementation must establish these dependencies:

1. A kernel-owned association between current task incarnation, MM lifetime, accepted image, brk state, limits and lock/credential policy, including exec, exit and reuse.
2. A same-owner, stable-generation capture of endpoints, min/current break, soft/hard limits, locked pages and authenticated facts.
3. Ordered HIA composition preserving the Linux decisions and byte/address/page distinctions.
4. One 5,184-byte v2 ownership union, global epoch and actual PT0 obligations across anonymous memory, heap and usercopy consumers.
5. Actual physical zero/publication/transfer outcomes and preservation of previous state on failure.
6. Real syscall/frame/process roots, complete transitive caller stack and architectural return for one exact image. Component stack estimates exclude outer caller debt.
7. General process/VMA/concurrency behavior and independent pinned Linux/upstream workloads.

Pointers, task numbers and default Boolean fields cannot supply the absent authority. Existing compile/static receipts do not close these active-runtime obligations.

## Original whole-Linux target

| Inventory | In progress | Not implemented | Complete |
| --- | ---: | ---: | ---: |
| 17 whole-system gates | 12 | 5 | 0 |
| 422 x86 syscall-table rows | 39 | 383 | 0 |
| 347 immediate source-family subdirectories | 3 | 344 | 0 |

The syscall rows comprise 339 common, 47 native-64 and 36 x32-specific entries, with 386 distinct names. The special x32 rows do not enumerate the entire x32 ABI. The five MM source-family rows are immediate subdirectories, not all MM semantics. Categories overlap: do not sum them as blockers or compute a completion percentage.

Scheduler/processes, concurrency/ordering, upstream test compatibility, whole-system workloads and full HIA closure remain unimplemented whole-system gates. General faults, COW, reclaim/swap, SMP/RCU, credentials, storage durability, networking, all baseline architectures/drivers and unmodified userspace remain in scope. The ledger retains `inventory_complete=false`, `full_rewrite_complete=false` and Linux acceptance `HOLD`.


## Combined stack-outline graph preparation

The [combined outline graph template](disk-init-combined-outline-vm-account-analysis.md) now replaces the two old anonymous-map and brk/MLOCK providers in place, retaining 94 original objects and the two existing accounting objects. Independent source review confirms the required 98 objects, 109 exports, 93 imports and 130 external CALLs while preserving all original reader, profile and terminal constraints. Its actual object and review identities remain pending. The [fixed original compiler preparation](disk-init-stack-decomposed-original-compilation.md) retains both original toolchains and checks every saved input copy; neither template activates the runtime or claims a new link result.

The original four-call compiler observer and the combined graph remain separate stages. Actual source-model and author receipts must be bound before compilation, and independently checked actual new objects must be bound before linking. The original 96-object image and its measured stack bounds remain the latest actual results.

The [combined five-entry stack templates](disk-init-combined-outline-vm-account-component-stack-draft.md) now require the same actual replacement objects, graph and independent review before any observation. Independent review and root text comparison preserve all original Analyzer rules and the `(bound + 8) * 3 + 4096` capacity calculation. The exact source relation recovers both original templates through 24 inverse changes. Actual object, image and objdump identities remain pending; no new bound is reported.

## Overcommit decision source

The new [Linux overcommit snapshots](linux-vm-commit-policy.md) implement the pinned commit-limit calculation and admission decision in ordinary HIA, with explicit signed/unsigned conversions, administrator and process reserves, and an exact rollback-request record. A 64-step HIA divider preserves the original wrapped-product-before-division order without adding an opcode. Both HIA source reviews are complete. The [ordinary source-model campaign](linux-vm-commit-policy-source-model.md) now also has independent and root source reviews: it uses the unchanged original model, a direct integer-division oracle, complete guarded buffers and original access receipts. The [branch-only original-model CI](linux-vm-commit-policy-model-ci-template.md) has completed successfully in [run49985890428](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49985890428). Its [complete original evidence](../validation/linux-vm-commit-policy-source-model-ci-49985890428/README.md) retains all 43 run files, 3,745 ordinary returns and six separate pre-entry alias refusals; two byte-custody reviews check the full archive, reports, logs and all source copies. The independently and root-reviewed [saved-data CI](linux-vm-commit-policy-saved-review-ci.md) completed successfully in [run49995113070](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49995113070). Its [complete 38-file result](linux-vm-commit-policy-saved-review-ci-49995113070.md) preserves the actual independent numeric review of 3,745 ordinary records, six pre-entry refusals and all 7,502 original attempt-ledger events. Independent and root custody checks cover every original member, source copy and full export. The reviewer made zero new HIA source-model or compiler calls. The [bound original-compiler CI](linux-vm-commit-policy-original-compile-bound-ci.md) now fixes the complete 65-input chain and has passed root source/binding review. Its [recovered original compiler result](linux-vm-commit-policy-original-compile-ci-recovery.md) confirms two unchanged-compiler exits of zero and identical complete 12,320-byte objects, with 672 bytes of metadata for the two exports. Root checked the full saved ELF structure and metadata. Recovery read every member of the original 81-file outer archive and 49/60/20-file nested archives. The parent CI remains failed at its original 24 MiB full-log export gate; the original object, raw reports and failure are preserved together. Genuine MM observations and per-CPU accounting integration remain pending.

The limit interface transforms a 40 byte record into 8 bytes; the admission interface transforms 104 bytes into 24. Its function status is separate from the Linux 0/-ENOMEM result. The after-accounting counter field preserves the actual original SMP/UP helper result. The source returns an explicit rollback requirement and original pages argument; live counter updates and caller authority remain integration obligations.

## Committed-as per-CPU batch source

The new [committed-as batch calculation](linux-vm-committed-as-batch.md) implements the SMP x86-64 per-CPU accounting threshold in HIA, including exact 64-bit division, policy scaling, the CPU floor and INT_MAX clamping. The source, byte interface and mathematical relation have independent reviews. Real configured CPU counts and synthetic wrap32 inputs are explicitly distinguished. The [ordinary batch campaign](linux-vm-committed-as-batch-source-model.md) has passed independent and root source review with sixteen frozen inputs, a direct integer-division oracle and full guarded-buffer receipts. Its 2,454-case static upper bound is not an observed case count. The independently reviewed [branch-only batch CI](linux-vm-committed-as-batch-source-model-ci.md) completed successfully in [run49992399812](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49992399812): 2,283 ordinary returns and three separate pre-entry alias refusals in one original driver process. Its [complete 47-file evidence](../validation/linux-vm-committed-as-batch-source-model-ci-49992399812/README.md), both raw reports, full log exports and all 20 CI/17 model input copies have passed root byte-custody review. The [independently reviewed saved-record checker](linux-vm-committed-as-batch-saved-review.md) now binds the complete successful original archive through an independently and root-reviewed single-child CI. All 27 source inputs and six complete evidence files are fixed. Its [actual saved-data CI](linux-vm-committed-as-batch-saved-data-ci-result.md) completed successfully in [run50002147932](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50002147932): one 0.815885-second reviewer process checked all 2,283 ordinary records and three separate pre-entry refusals, including 4,572 original ledger events. Independent and root custody reviews recovered all 40 original members, the complete 2,286-row check output and both raw reports from four complete log exports. The original HIA model was not rerun. The [original two-call compiler template](linux-vm-committed-as-batch-original-compile-template.md) has now passed independent and root source review with 28 frozen inputs, the unchanged original toolchain restorer and exact 352-byte metadata contract. The original template keeps its historical unbound digest. The separate actual-bound adapter now fixes both original reports and has passed root review of all 16 unchanged complete functions and the 23-file evidence mapping. The [batch original-compiler CI](linux-vm-committed-as-batch-artifact-only-compilation.md) is now activated after independent and root review of all70 inputs, the unchanged two-call original compiler path and the86/217-member complete-artifact contract. Its actual object, successful upload and full remote custody remain pending, as does live counter-policy publication.

## Actual anonymous-map union binding

The [bound saved-union checker](disk-init-anon-map-outlined-saved-shards-bound-review.md) now names the three successful original jobs from run49991223594 and all twelve complete evidence transports. Root independently checked its two descriptor replacements, the collector's five replacements, unchanged whole function suffixes and all 29 source files. The branch-only workflow starts one existing pure-data review with a 2,400-second child bound. It restores all 171 original input files and retains complete compact originals plus the three derived review outputs in a 50-member archive. Actual output sizes must satisfy the unchanged 96-file, 64 MiB member, 128 MiB archive and 24 MiB encoded-export bounds. The [three-shard original compiler adapter](disk-init-stack-decomposed-sharded-original-compilation.md) now has independent and root source review, with 57 fixed inputs and unchanged original four compiler calls. It requires both original author checks, all three actual model reports, the real positive saved-union receipt, complete 171-file byte/mode readback and the two separate derived data files. Its prerequisite digest remains null. The original union child result has now been recovered from the failed-export run50000915540: it passed over all1,190 ordinary histories,2,380 entries/returns and six whole alias histories. The full original archive was read and its source/evidence identities were checked. The parent CI retains its export-failure conclusion. The [complete derived gzip](anon-map-outlined-union-trace-git-transport.md) is now preserved through22 remote Git parts, with independent root reconstruction of all8,539,241 original compressed bytes and131 source-read ranges. The six-prerequisite original outline compiler binding and actual compilation remain pending.

## Per-CPU counter fold source

The [HIA fold component](linux-percpu-counter-fold.md) completes a further numeric part of the committed-as accounting route. Its exact24-byte observation contains global signed64 bits, the fresh current-CPU signed32 local value in the low32 bits and signed64 amount bits. It captures all inputs, computes `G + (sign_extend32(L) + A)` modulo2^64, then writes the proposed global result and a zero local word into a separate16-byte record. Shape refusal has no content access. Independent and root source reviews preserve the original2403-byte helpers and all16 frozen source inputs. The [ordinary source-model driver](linux-percpu-counter-fold-source-model.md) now has independent and root source review. Eleven full-text inverses preserve the original campaign framework and unchanged17640 core; 24 fixed dependencies and all25 future input snapshots are bound. The finite recipe has a static cardinality of1,793 ordinary cases and three pre-entry overlap attempts, with full guards, ordered byte-access hashes and a direct signed-integer/modulo oracle. The [single original-model CI](linux-percpu-counter-fold-source-model-ci.md) is now activated after independent and root review of all28 inputs and its unchanged original process/limit/failure framework. Its [actual30-file model and complete63-file CI evidence](../validation/linux-percpu-counter-fold-source-model-ci-50008073814/README.md) are now preserved and have passed root byte/mode custody review. The original process returned1,793 ordinary cases, rejected three overlaps before entry and exited0 in1.916715seconds. Independent saved-data qualification and original compilation remain pending. The component requires a trusted producer and later protected publication; it does not implement the lock/IRQ/CAS/migration path or authenticate a numeric CPU record.

## Per-CPU add-batch plan and retry

The [HIA plan/retry component](linux-percpu-counter-add-batch.md) implements the selected x86-64 local compare-exchange branch's numeric decision and operands. The plan takes 24 bytes, retry takes 32, and both fill a 40-byte record after capturing all input words. Independent and root source reviews bind all 15 original references and the unchanged 2,403-byte word helpers. Its [ordinary model driver](linux-percpu-counter-add-batch-source-model.md) has now passed independent and root source review: 22 fixed dependencies, the unchanged original17640 core, a finite recipe of 2,764 ordinary cases and six pre-entry aliases, and complete guarded-byte and invocation-ledger readback. These are planned counts. The [single original-model CI](linux-percpu-counter-add-batch-source-model-ci.md) is now activated after independent and root review of all26 fixed inputs, the unchanged single-child framework and complete59-member evidence contract. Its successful [run50021174663](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50021174663) now has complete original59-member custody:2,764 ordinary entries/returns, six separate pre-entry refusals,2,770 trace records and5,540 ledger events. The original child exited0 in5.866346seconds; independent saved-data review and original compilation remain pending. Actual CAS, protected slow reread and original-C overflow/minimum-absolute target equivalence remain open.

A failed size4 CAS updates only the low32 of the prior signed64 cursor. Retry retains high32 and calls the same threshold calculation, allowing either a fresh CAS attempt or protected slow handling. The slow path still requires the real protected fresh CPU-local read consumed by the separate fold component. Source-model observations, original compilation, S64_MIN/signed-overflow original-C target equivalence and live CAS/lock/IRQ/migration integration remain pending.

## Fold saved-data and original compilation

The [saved-data reviewer](linux-percpu-counter-fold-saved-data-review.md) and [original two-call compiler template](linux-percpu-counter-fold-original-compile-template.md) now have independent source review. The reviewer binds the 25 model / 28 CI / 63-member original interface and independently checks signed-low32 addition, full guards and 13/713/715 receipt algebra. The compiler template retains the original 58c compiler and restorer 1c, with 40 fixed files and an expected 86-file output. The actual original fold model is now available with complete63-member custody and1,793 ordinary returns plus three pre-entry refusals. The [saved-data reader is now bound](linux-percpu-counter-fold-saved-data-review-bound.md) to the exact original result, with independent root review of both literal replacements, all37 unchanged functions,63 members and35 runtime inputs. Its [single pure-data CI](linux-percpu-counter-fold-saved-review-ci.md) is now activated after independent and root review of all41 fixed runtime inputs and the48-member output contract. The official saved-data run50025766557 and full48-member custody now pass, with all1796 original records and3592 ledger events checked by the exact bound reader. Its original compiler prerequisite is being bound. No original compile or runtime result is inferred.

## Per-CPU counter read snapshots

The [HIA counter read snapshots](linux-percpu-counter-read.md) now preserve the pinned Linux configuration difference: ordinary read and UP read_positive return all count bits unchanged, while SMP read_positive maps negative signed64 to zero. Both entries require separate exact8-byte views and capture all input before writing. Independent root source review checks all9 frozen references, the unchanged2403-byte helpers and the original six-word/effect contract. The [original17640 campaign source](linux-percpu-counter-read-source-model.md) now passes independent and root source review:18 fixed dependencies,11 complete inverse substitutions,17 unchanged original definitions, and a finite planned1080ordinary/six-alias recipe. The [single original-model CI](linux-percpu-counter-read-source-model-ci.md) is now activated after independent and root review of all22 sources, unchanged single-child handling and the complete51-member archive contract. The [original two-compiler template](linux-percpu-counter-read-original-compile-template.md) also passes independent and root source review:34 fixed inputs,12 unchanged generic definitions,two672-byte-metadata exports and74 prospective output files. Its actual prerequisites remain unbound. Actual original-model run50028407932 now has full51-member custody,1080 ordinary returns and six separate aliases. Saved-data review, compilation, READ_ONCE capture and live caller integration remain pending.

## Add_batch saved-data source review

The [independently reviewed reader](linux-percpu-counter-add-batch-saved-data-review.md) retains all59 original archive members, complete guarded roots and six separate pre-entry alias refusals. Root reviewed29 full source inputs,16 exact inverse patches and22 unchanged definitions. Retry preserves old high32 and replaces only observed low32. The sole actual-pins literal now also passes independent root review, preserving all37 functions and binding33 runtime input files. The [single saved-data CI](linux-percpu-counter-add-batch-saved-review-ci.md) is now activated with33 fixed sources,six original evidence files and the46-member output contract. Root independently checked all source relations and unchanged process/archive limits; its actual numeric result remains pending.

## Captured per-CPU sum

The [new HIA captured sum](linux-percpu-counter-sum.md) now folds the global64-bit count and a length-derived list of signed-low32 local values, then applies the SMP-positive clamp only to the final total. Both UP roles reuse the existing identity export. Root independent review covers all14 fixed references, the exact original2403-byte helper suffix and the bounded-offset/all-input-before-output argument. The new source has two exports,5functions and22blocks; its [single original-model CI](linux-percpu-counter-sum-source-model-ci.md) is now activated after independent and root review of30 exact inputs and66 archive paths. The [complete original result](../validation/linux-percpu-counter-sum-source-model-ci-50045657577/README.md) now passes independent and root custody of2034 whole records,4068 ledger events,all66 archive members and31 model files. Independent saved-data numerical review and original compilation remain pending.

