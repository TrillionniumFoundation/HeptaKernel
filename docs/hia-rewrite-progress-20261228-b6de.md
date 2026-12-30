# Full-HIA rewrite progress: b6dee9659703

Reviewed main: [c35d9920fbe4c76565c7806172b5b7860e1bb8ce](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c35d9920fbe4c76565c7806172b5b7860e1bb8ce). Baseline: 4b3cdee511cf24e04bd450244f7e51a50b8aa7c0. This run has published 88 implementation and validation batches. Evidence-only publications do not add new native calls. Updates use an expected-parent check followed by independent branch, parent, tree and complete changed-file readback.

Full Linux acceptance remains **HOLD**. The completion flags and scope have not been reduced.

## Current update through batch 88

| Component | Current verified state | Remaining work |
| --- | --- | --- |
| Bounded string utilities | Complete 47-file source/native evidence published in batch 73. The original campaign made 4,177 HIA calls, including three deliberately incorrect variants; its independent saved replay rejected 494 malformed records. | Kernel callers and default runtime adoption |
| Bounded strnchrnul / strsep | Batch 77 publishes all 46 files and 5,377,395 bytes. The original campaign made 163 HIA calls, 163 C wrapper calls and 163 getter calls, with 110 observed original top-level C entries. The independent saved replay read 582 bound inputs and rejected 418 malformed records. | Kernel caller qualification and default runtime adoption |
| Bounded in4_pton | Batch 83 publishes all 55 files and 6,524,575 bytes after complete remote readback. Native qualification and the independent saved replay passed: 1,201 HIA calls, 1,201 wrappers, 1,201 getters, 1,142 original C entries and 431 malformed-record refusals. | Kernel caller qualification and default runtime adoption |
| Bounded legacy in_aton | Batch 88 publishes 52 files / 8,723,373 bytes. The original R2 campaign and sole saved replay passed: 1,200 HIA calls, 1,200 wrappers, 1,200 getters and 1,153 original C entries; all complete evidence is now published. | Kernel callers and default runtime adoption |
| Bounded Base64 encoding and decoding | Batches 79 and 81 publish HIA source, source evaluation, the fixed original-C reference and independent source reviews. All 9,057 interpreted source calls and their 422,549 memory events were checked. | Native harness independent review was platform-stopped; no new compiler/C/native calls and no review PASS |
| Bounded glob_match | Batch 84 publishes HIA source and all 758 interpreted source calls. Batch 85 adds 41 files / 243,671 bytes for the exact original-C reference and source checks. | Native qualification and kernel caller integration |
| UCS-2 length and UTF-8 helpers | Batch 86 publishes five HIA exports and 20 files / 397,551 bytes. All 3,163 interpreted calls passed; the independent model checked 29 literals and all 65,535 nonzero code-unit widths. | strscpy diagnostics and native/kernel qualification remain |
| UCS-2 comparison | Batch 87 publishes 18 files / 336,655 bytes. All 1,978 interpreted calls passed, including 16 actual shared-backend cases with independent logical bounds. | Original-C bridge, native qualification and kernel caller integration |

### IPv4 complete evidence publication

The IPv4 campaign observed 1,076 ordinary calls, 17 raw-shape calls, 64 geometry calls, eight same-allocation calls, 33 protected-child calls and three incorrect variants. It retained 7,206 attempt/return events, two caller updates and 4,780 allocations. Twelve actual original-C dependencies and the original 65,536-byte stack gate passed. The sole public replay read 613 bound inputs and allowed four static decoders with paired spawns; it made no new target, C, getter, compiler or target-library calls.

Its published archive preserves 1,063 logical files, 449 complete payloads and 78,949,469 logical bytes. The independent archive reader consumed all members of the 2,348,496-byte archive. All 55 publication files were downloaded completely from the immutable candidate and compared with their original bytes before the branch update. The process gzip expands to all 9,607,608 original bytes and was compared in full. Packaging and publication added no target calls.

### Legacy in_aton compiler correction and native qualification

The first native build stopped with subject compiler exit 2 before an object or target call existed. The original failed process, empty compiler streams and report remain retained. Source inspection found checked shifts in a private byte-order helper whose effect declaration omitted trap. The R2 source changes only that private declaration from effects() to effects(trap); the fixed compiler, numeric instructions and access behavior remain unchanged. The author now explicitly checks all three checked shifts and rejects the original omitted-effect form.

The R2 source campaign passed 1,112 interpreted calls: 1,102 ordinary cases, three invalid-shape cases, four reused-source calls and three incorrect variants. Its 9,552 loads, zero stores and two caller updates were independently checked. Complete R1/R2 journals have identical numeric cases, roots, access traces, step counts and returns. Four cross-process Python object identities were compared within each run instead of requiring unrelated processes to reuse the same address.

Actual compilation produced identical subject objects from two compiles. The correct entry requires 12,928 stack bytes under the unchanged 65,536-byte policy. The native campaign passed 1,197 correct calls and three deliberately incorrect calls, including 64 geometry cases, four same-allocation calls and 24 protected cases. It retained 7,200 call events, 2,394 guarded allocations, 88 source inputs and 397 artifacts. The original C reference compiled nine actual dependencies and exposes its observed entry through a volatile marker.

The sole independent public saved replay read 515 bound inputs, rejected 159 malformed records and recomputed four static builds and export paths. Its four decoder processes and paired spawns are static data analysis. It made no new HIA, C, getter, compiler, target-library or target-child calls. Batch 88 publishes the complete evidence: 1,099 logical files, 472 unique payloads and 45,038,525 logical bytes. The 2,830,080-byte archive retains all original qualification inputs/artifacts, 51 original process documents, the frozen plan and 25 review additions. An independent data reader checked every one of the 473 USTAR members and all 1,805 recorded identity bindings. Root downloaded all 52 candidate files and independently checked their full byte lengths, SHA256 and Git identities. Direct original-byte comparisons covered 49 files on the host and the three large files in the transfer owners' controllers. Packaging added zero qualification calls; original failures, the explicit auxiliary stream gap and R4 UNKNOWN remain preserved.

### Base64 source and original-C reference

The HIA module implements standard, URL-safe and IMAP alphabets with six physical argument words, complete u64 flag checks, explicit input/output extents and exact error-prefix behavior. It contains four functions, 80 blocks and 434 instructions. Source interpretation covered 9,006 ordinary cases, 40 metadata cases, eight same-allocation calls, three incorrect variants and three caller updates. The independent complete-journal review checked all 219,135 loads and 203,414 stores, including preserved prefixes on decode failure.

The published C fixture retains the complete original Linux base64 implementation and the required original type declarations. Its pure source check binds 12 prospective compile inputs and 13 lexical include edges. GNU GCC's documented signed-shift behavior is an explicit reference contract; actual compiler identity, dependency closure, dynamic exports, native memory results and saved replay remain to be qualified. The native harness was prepared as frozen source. Its independent review was then stopped by the platform safety check for possible cybersecurity risk. The exact blocked action is unknown; the agent's last confirmed operation printed cached source text. The review is incomplete, has no PASS, and created no compiler, native or C execution. This workstream remains stopped and is not being retried.

### glob_match source qualification

Batch 84 adds the HIA `glob_match` adapter with two bounded read-only views. Its three functions preserve Linux's original string-before-pattern demand order, malformed-class fallback and latest-star retry behavior. The source does not impose a fixture-size limit on the ABI and does not prescan for NUL. The complete fixed originals and ATA consumer evidence are retained.

Actual source evaluation completed 723 ordinary calls, 25 required-read boundary calls, three invalid-shape calls, four reused-buffer calls and three deliberately incorrect implementations: 758 total calls. It recorded 24,497 virtual loads, no stores and two caller updates. The fixed fixtures contain 64 original KUnit rows; those rows were interpreted through the HIA source harness, not executed as kernel KUnit tests. The independent source review and root full-file review passed. Source interpretation added no compiler, original-C, native, target-library or guest calls. All 21 publication files were read back completely before the branch update, and the final commit, parent and tree were independently checked.

Batch 85 additionally publishes the fixed original-C reference preparation: 39 new source files, the source-check report and root review, totaling 41 publication files and 243,671 bytes. The source-only preflight checks 53 inputs, 29 prospective compiler dependencies and 34 lexical include edges. All 12 retained regions were compared with their full original parents. No compiler or original-C call was performed by that source preparation.

### UCS-2 five-export source qualification

Batch 86 publishes the fixed HIA implementations of ucs2_strnlen, ucs2_strlen, ucs2_strsize, ucs2_utf8size and ucs2_as_utf8. Actual author checks rejected 28 malformed-source changes, including 20 independent typed-parser refusals. The source campaign completed 3,152 ordinary calls, three exact wrong-template witnesses and eight calls on the same Python allocations, with two caller updates. Its 6,328 events and 1,138 lossless full-offset load traces retain complete roots and ordered byte changes. These source observations add no compiler, original-C, native, library or guest calls.

The implementation retains the original byte-size/count distinctions, separate surrogate code units, whole-code-unit output and conditional NUL behavior. It explicitly preserves the original 32-bit conversion cursor; the huge-domain wrap example remains an unexecuted algebraic witness. All 20 candidate files were read back completely and matched before the expected-parent main update; the branch, parent and tree were independently confirmed afterwards.

The original 14-file preparation and its controller-loss gaps remain historical. Root reread all files after the controller reset, and original report UTF-8 preserves full integer lexemes. The preparation author's literal rereview is identified as such, separate from root's full implementation review and actual source campaign.

### Storage recovery and unchanged acceptance scope

A new receipt write returned ENOSPC, and several new job launches could not be confirmed. Those original requests and failures are retained as UNKNOWN where no authoritative terminal result exists. The original root inventory launch was fenced against future execution before a new diagnostic attempt. The later read-only inventory completed successfully and observed 91,972,132,864 available bytes.

Only one 75,790-byte redundant Git-download cache file was removed in this workstream after its bytes were matched to the already published commit. Original source files, native observations, logs and archives were preserved. The later available capacity is an observation, not a claim that this cleanup freed that amount.

Source interpretation, synthetic preparation, native execution and data retention retain separate counts. Earlier preparation paragraphs below keep their historical observations. Default-runtime, coverage and whole-Linux acceptance fields remain unchanged. The four earlier execution stops remain in force, and the Base64 native-review stop is recorded as the fifth blocked workstream.

### UCS-2 readonly comparison

Batch 87 publishes the fixed Linux ucs2_strncmp HIA source with exact -1/0/+1 returns, unsigned16 ordering and full-u64 count. The root review corrected an unnecessary readonly-disjointness restriction in the unexecuted R1 preparation. R2 keeps the HIA bytes unchanged and admits identical or overlapping readonly views. Its actual 1,978 source calls comprise 1,951 ordinary, three incorrect witnesses, eight same-allocation calls and 16 shared-backend calls; three caller updates are recorded separately. Every alias case uses one actual bytearray with independent per-view bounds and complete deduplicated before/after storage. The author rejected 28 malformed sources, including 20 typed refusals. Complete actual reports were published as original UTF-8. Compiler, native, original-C and guest counts are zero; default adoption remains false.

### UCS-2 copy and warning contract

The fixed ucs2_strscpy guard is count==0 or WARN_ON_ONCE(count>INT_MAX/sizeof(*dst)); in the selected LP64/int32/u16 representation, the last nonwarning positive count is 1,073,741,823. Zero count short-circuits the warning expression. Normal truncation preserves copied units and overwrites the final unit with NUL before returning -E2BIG. The oversized branch needs the selected kernel warning path, shared once-state lifetime, reset/concurrency, suppression and possible panic behavior. The read-only study retains 17 original Linux files and two profile files in its local source corpus, verifies four fixed driver calls, and creates no implementation or replacement warning system. The contract and pins are published under research/ucs2-strscpy-contract-20261228; fixed-callsite discovery is not claimed exhaustive.

## Current coverage

Counts were read from compatibility/coverage.json at immutable Git blob 2537803d0b4850cecf6b64ed9dde4f6ab81c02e7, 1058799 bytes. Linux baseline: 7.3.4, commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

| Inventory | Total | IN_PROGRESS | NOT_IMPLEMENTED | Complete |
| --- | ---: | ---: | ---: | ---: |
| Whole-system gates | 17 | 13 | 4 | 0 |
| x86-64 syscall table rows | 422 | 42 | 380 | 0 |
| Source-family obligations | 659 | 5 | 654 | 0 |
| Architecture obligations, included above | 22 | 0 | 22 | 0 |
| Driver-family obligations, included above | 145 | 2 | 143 | 0 |

These are acceptance obligations, not a percentage of Linux rewritten. The source-family inventory also includes documentation, tooling and configuration. The architecture/driver counts are not counts of supported architectures/devices. inventory_complete and full_rewrite_complete remain false.

## Default runtime and distinct candidates

The original 101-object runtime and 102-object configuration runtime have complete builds. The latter passed the original complete production configuration matrix: 24 actual boots, 696 captures and 696 returns; 16 configuration observations and eight early zero-header refusals. Its unchanged aggregate entry passed. See [production matrix](../validation/native-runtime102-production-v1-20261228/README.md).

The separate default101 close_range campaign retained eight boots, 328 returns, 56 close_range calls and 16 observed execve ENOSYS returns.

Default101/102 execve(59) and uname(63) still return ENOSYS. New exec components and the owned-uname static candidate are not default-path adoption. The exact pinned QEMU 10.0.13 and dependencies were restored in a private directory.

## New HIA exec components

| Component | Ordinary/link graph | Actual saved observations | Remaining integration |
| --- | --- | ---: | --- |
| Vector and startup stack preparation | Ordinary borrowed-view owner | 125 | Actual task-owner invocation |
| FD/ELF/vector joint plan | Nine objects, 21 ABI records, 12 relocations | 311 | Owned input and publication |
| Commit preparation | Twelve objects, 30 ABI records, 17 relocations | 89 | Complete callback stack and actual publication |
| Owned argv/envp capture | Four HIA objects and three external relocations | 191 public calls | Privileged copy success, pathname/image selection and default adoption |

The required standalone stack budgets are 56,128/65,536 bytes for the joint plan and 64,432/65,536 bytes for commit preparation. These are acceptance budgets, not measured running stack usage. Preparation has a static export bound of 20,104 bytes plus an eight-byte entry return address; the unchanged rule requires three times that total plus 4,096 reserve bytes. An additional composed caller may therefore increase this peak by at most 368 bytes under the same limit. Neither standalone result is a complete callback stack proof. Commit preparation preserves the actual raw160/context122880 roots and prepares FD/CLOEXEC, executable-pin, stack, return-frame and NONBLOCK changes only in private memory.

Capture's 191 calls comprise 138 main captures, 34 real HIA vector consumers, five real-graph refusals, four protected children, two incorrect HIA implementations and eight planner-status controls. The consumers produced 31 successes and three E2BIG results. Positive main transport uses an explicit C double. Actual privileged-copy successes and guest boots are zero. Fifteen saved-evidence alterations are rejected.

The consumer must first require the **current invocation's return value to equal zero**. Early shape/number refusal preserves the supplied workspace and can preserve an older READY header. The historical 191-call corpus did not deliberately reuse a successful READY workspace.

A separate fresh campaign now records **13 actual calls on the same nine live allocations**: initial success, six length refusals, four syscall-number refusals, one admitted transport refusal, and recovery. Ten early refusals retained the complete old workspace; the admitted refusal cleared READY; recovery republished it. It retains complete before/after roots and guards, 19 C-transport trace entries, and all 234 dependency payloads. Independent saved replay and portable replay from 226 frozen source files passed eight semantic evidence controls.

This historical workspace campaign tests the consumer predicate in Python. The separate ordinary HIA capture-to-private-preparation consumer now has published source in [1764751](https://github.com/TrillionniumFoundation/HeptaKernel/commit/176475152dc686cdf7f6e961010e58d5b9a0071e). Native composition, independent record review, full root static verification, saved replay and the complete archive review pass. Its complete frozen 65,965,144-byte archive and guarded replay are published in [0910a956](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0910a9568eb0defdb02cd2980dc0423dc46b8db5). See the [workspace reuse evidence](../validation/native-exec-capture-workspace-reuse-v1-20261228/README.md), [call contract](disk-init-production-exec-capture-v1-call-contract.md), [capture](disk-init-production-exec-capture-v1.md), and [preparation](disk-init-exec-commit-prepare-v1.md).

## uname, ext2 and retained native evidence

The initial UTS owner/frame route retained 3,746 frame calls, seven owner calls and every one of 3,707 legal output offsets. A separate compatibility fixture passed 38 boots and 66 captures/returns. The 103-object owned-uname candidate has complete static text/relocation/metadata/stack bindings and 15 rejected controls, but no owned guest qualification or default adoption.

Typed ext2 openat now uses bounded HIA string search. Candidate and retained original each ran 477 cases; 2,862 root observations and ten controls are retained. Its required standalone stack budget is 64,288/65,536 bytes under the unchanged policy.

The separately named [compact ext2 entry](ext2-readonly-compact-v1.md) is published in [ae56345](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ae56345a2d411c66d0337443dbbcee1cdf9fc086). It partitions the public entry while preserving the original 18 helper bodies and reversibly retaining all 21 original blocks. The actual ordinary campaign records 469 pairs of complete original/candidate returns and buffers, plus seven protected-page cases for each implementation: **952 native calls**. Both implementations use the original qualified views compiler and unchanged gates. Standalone peak falls from 16,080 to 13,392 bytes; the compact policy requirement is 44,272/65,536. Independent public Make saved replay checks 718 artifacts and every record with zero new native calls. The complete ordinary evidence archive is published in [d3eaa943](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d3eaa9433cfbd60d0435c80612ade23173f36d63); the full103 static composition is also published below.

The separate opt-in close_range/exec fixture and the default101 close_range campaign retain separate image identities and counts. Their outcomes cannot be combined into default exec adoption.

| Retained campaign | Original entries | Saved records | Evidence boundary |
| --- | ---: | ---: | --- |
| fstat, path-stat, newfstatat | 39,475 | 39,306 | fstat/newfstatat full objects match102; path-stat source membership only |
| Memory admission/startup/frame | 7,871 | Full original records retained | 530 C-provider calls counted separately |
| Anonymous memory and usercopy | 35,832 | 3,252 | Includes 32,580 zero-reader calls with aggregate-only original evidence |

The anon/usercopy saved replay checks 119,664,347 root bytes and 279,552 recorded guard bytes, with 15 negative controls. The original zero-reader campaign saved only four aggregate rows, with **zero per-call returns/roots/guards available for saved replay**. A separate new ordinary-helper campaign has now closed that per-call observation gap for the fresh run. The standalone coordinator's complete caller does not match the candidate merely because its providers do. See [anon/usercopy evidence](../validation/native-disk-init-anon-usercopy-frontier-v1-20261228/README.md).

The new zero-reader campaign saved **32,580 actual returns and complete per-call observations**: 16,304 byte reads and 16,276 word reads, including 15,968 endpoint calls. Before and after each retain 132,471,936 root bytes and 2,085,120 actual guard bytes. Ten complete content-addressed payloads preserve repeated byte sequences. The exact original schedule and oracle were reused; old aggregate-only evidence is unchanged. Both relocated and root-independent archive replays passed all records and 16 evidence controls. Full zero-owner entries, physical writes, new HIA compilation, and guest boots are zero. See [new zero-reader observations](../validation/native-disk-init-anon-zero-readers-observed-v1-20261228/README.md).

## Native library primitives

The new [HIA 64-bit sorting exports](native-linux-sort-words-v1.md) are published in [774d210](https://github.com/TrillionniumFoundation/HeptaKernel/commit/774d210b0d05b2cbb7955ca430dd8548df9fb412), with the complete [native qualification capsule](../validation/native-linux-sort-words-v1-20261228-r2/README.md) in [5850843](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5850843856f56b00f94bae361e4e17cae86cc753). The two exports sort signed or unsigned little-endian 64-bit integers in a bounded resident mutable view, including unaligned subranges. Shape rejection precedes all data access; admitted counts zero and one perform no data loads or stores.

The actual campaign has **4,336 ordinary correct calls, 32 protected-page correct calls, 4,112 original Linux C reference calls in user space, and three compiled incorrect-implementation calls**. Full allocation bytes and guards are retained. Both exports have a 7,408-byte entry-inclusive static peak and require 26,320/65,536 bytes under the unchanged policy. Saved replay passes all records and all four original build stack reconstructions, with four actual execution-refusal probes and zero new target/compiler calls. The initial paired-spawn guard failure is retained; the corrected separate driver invokes the unchanged full verifier.

The source review found no blocking defect within this ordinary resident-array contract. Independent archive review compared all **261 logical files / 12,124,351 bytes**, including 54 actual source inputs, as 137 deduplicated objects. The complete archive is 2,303,612 bytes. Four system tools remain pinned replay prerequisites. The frozen source-lock label `kernel_source_executed=false` is imprecise: original Linux sort.c actually executed in user space 4,112 times; guest and kernel-mode execution remain zero. General comparator callbacks, arbitrary records, custom swaps, scheduling, concurrent callers and default adoption are separate obligations.

The bounded readonly binary-search source and qualification harness are published in [05df76c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/05df76c164d82f7576697e29bfd15ca30dbebf1f). Actual calls are 10,168 ordinary plus 147 protected-page correct HIA calls, three compiled incorrect implementations and 8,962 original Linux C calls. The independent Python model uses bisect equal-index intervals; actual C and HIA duplicate results must also match. Public saved replay recomputed four original static builds, rejected twenty altered records and exercised four execution blockers with zero new target/library/compiler activity. The unchanged source has five functions and 4,033 bytes, with a 4,464-byte entry-inclusive peak and 17,488/65,536 policy requirement. Its 5,328,852-byte archive contains 264 logical files and passed an independent every-member/every-original-byte check; its full evidence package and independent root artifact review are published in [45ba0092](https://github.com/TrillionniumFoundation/HeptaKernel/commit/45ba0092c1535683b0c6d9874942d161d9d93d5d).

Six bounded readonly tree-navigation exports are published in [3e8ca5d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3e8ca5d7e91b1af34e42eb2d281f1716c78e56c3). The successful 13,162-byte HIA source has twelve functions, no stores or imports, explicit view/ID bounds and a finite traversal budget. It preserves the original distinctions between EMPTY_NODE handling and postorder. Actual qualification records 17,291 ordinary plus 114 protected-page correct calls, three compiled incorrect implementations and 12,311 original Linux C calls. Whole C pointer arenas are observed and converted back to node IDs; the independent model selects answers from DFS inorder/postorder lists. Ordinary HIA/C roots and guards contribute 81,585,254 observed bytes. Public saved replay passes four static builds, twenty malformed-record controls and four execution blockers without new native calls. The unchanged stack policy requires 30,832/65,536 bytes for the 8,912-byte peak. The initial repeated-block-parameter compiler rejection, exact preimages and inverse renaming check are retained. Mutation, balance repair, RCU and default-runtime adoption remain separate work. Its 3,761,740-byte retained archive has 299 logical files and passed independent every-member/every-original-byte review. The complete archive, reports, exact terminal observations and retention tool are published in [076c857](https://github.com/TrillionniumFoundation/HeptaKernel/commit/076c857033a21a2e1f66994e8834793f11589d00), with all eleven file identities independently read back.

The subsequent independent source review found a concrete author self-check defect: the old overescaped block-header expression matched zero of the 59 actual block headers. The existing HIA source itself had unique definitions, but the old check did not enforce its documented block-parameter coverage. [8f3f8a6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8f3f8a6a339b0b487afc54242014a70739259f30) replaces that check with complete function/block parsing and function-local definition uniqueness, rejecting unparsed or incomplete structure and noncanonical SSA names. Five positive cases and 38 rejection controls pass, including reinjection of the historical expression. The actual author --check entry passes. All four generated HIA and canonical ABI byte sequences remain identical to their frozen counterparts; this qualification adds zero native, compiler, target-library, guest or saved-reader calls. It is a structure/name check, with type, control-flow and memory verification still provided by the existing compiler pipeline. See [self-check evidence](../validation/native-linux-rbtree-traverse-author-selfcheck-v2-20261228/README.md).

## Native integer powers and fixed-point logarithms

The unsigned integer-power component is published with its complete ordinary
qualification in [a3461b6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a3461b6828416cf33cacc3695d4d522f565b3366).
The two fixed-point logarithm entries and complete evidence are published in
[31e9a04](https://github.com/TrillionniumFoundation/HeptaKernel/commit/31e9a04cb66aba80756f50f703e6e2add3c5073d).
Both preserve fixed Linux source at commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d and use the unchanged qualified
compiler and admission policy.

| Component | Correct HIA calls | Incorrect HIA calls | Original Linux C calls | Actual attempt/return events |
| --- | ---: | ---: | ---: | ---: |
| Unsigned integer powers | 3,145 | 3 | 3,148 | 12,592 |
| Fixed-point binary and decimal logarithms | 5,518 | 3 | 5,521 | 22,084 |

The 1,327-byte power source implements `pow(base, raw_exponent & 0xffffffff, 2**64)`,
including zero-to-zero returning one and full unsigned multiplication wrap.
Its whole-domain loop invariant gives at most 32 iterations. The independent
case schedule retains 2,298 inputs with nonzero high exponent bits and 405
groups that share selected low exponent bits while retaining distinct raw inputs.
Its decoded body is 1,192 bytes, entry-inclusive peak 1,200 bytes, and unchanged
policy requirement 7,696 / 65,536 bytes.

The 36,095-byte logarithm source has two exports, five functions and a complete
256-entry fixed table represented by 64 packed HIA constants. It preserves
the original integer interpolation and decimal multiplier, including the wrapped
last table difference. The versioned scalar return carries the original numeric
low word and the number of reached warning requests in the high word.
The original-C wrapper observes actual warning reaches inside the unchanged
source. The 2,758 binary and 2,760 decimal calls include 34 such requests for
each entry. Actual loaded C-table bytes are bound to the original table and
retained before and after. Kernel warning diagnostics remain unintegrated.

| Logarithm export | Decoded body | Entry-inclusive peak | Required policy budget |
| --- | ---: | ---: | ---: |
| Binary | 10,024 | 10,032 | 34,192 / 65,536 |
| Decimal | 10,088 | 10,096 | 34,384 / 65,536 |

Each component's producer and independent root public Make replays pass.
Power replay rejects 33 malformed records; logarithm replay rejects 44.
Each passes four execution-blocking probes and checks all four saved builds;
the logarithm checks eight export-stack paths. Replay adds zero new target,
compiler, original-C or library-load calls. Original u64 inputs, actual returns,
events, complete loaded text and source closures remain in their raw records.

| Complete archive | Bytes | Logical files | Unique payloads |
| --- | ---: | ---: | ---: |
| [Integer powers](../validation/native-linux-int-pow-v1-20261228/README.md) | 679,372 | 290 | 141 |
| [Fixed-point logarithms](../validation/native-linux-int-log-v1-20261228/README.md) | 641,816 | 278 | 145 |

Archive SHA-256 values are
`af26a8d10abf6a9ee8d6d971b54fe9a6dff2da1678eb708c74577abb8d0ca587`
and
`e5009454283ab55fec1ad1c9ca050254a41d5bfb21937c8b79732690e2f87efa`,
respectively. Every archive member was independently read without extraction
or target execution. After publication, root fetched all 26 power files
(1,193,714 bytes) and all 29 logarithm files (1,168,340 bytes), including both
binary archives, and compared every decoded byte with the frozen originals.

The next ordinary component is the fixed-source LP64 rational approximation
result pair. A current-tree audit found no existing implementation. Its
independent 6,652-case catalogue and original-C adapter have been written;
pure Python checks pass 2,744 exact small-domain fraction-distance checks
and 1,434 closed-form zero cases. The model includes the original reachable
`2*t` wrap behavior. These are preparation results: no rational HIA/C target
calls or compiler invocations have yet been performed. HIA authoring and its
buffer qualification are in progress.

These mathematical components do not change default runtime adoption,
guest qualification, architecture coverage, or whole-Linux acceptance.


## Native rational approximation and reciprocal division

The LP64 `rational_best_approximation` adapter and its complete qualification are published in [ec8363e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ec8363e74c5832324e72faa7ca58e149f8bf653f). All four numeric arguments retain their complete u64 values and the original unsigned arithmetic, including the doubled-term wrap. A valid exclusive mutable view exposes two little-endian u64 output words in its first 16 bytes. Accepted test views are completely allocated; INT64_MAX is a formal bound, not an allocated test view. High-length and inaccessible-pointer refusals remain labeled raw-ABI negative controls.

| Rational qualification | Actual count |
| --- | ---: |
| Ordinary correct HIA calls | 7,000 |
| Protected host-memory correct calls | 49 |
| Incorrect HIA witnesses | 3 |
| Total HIA calls | 7,052 |
| C wrapper calls / separate getter calls | 7,052 / 7,052 |
| Wrapper-observed original-algorithm entries | 6,858 |
| Attempt/return event records | 42,312 |

The ordinary schedule includes 6,652 numeric cases, 192 geometries, 128 short views, 24 high-length refusals and four same-allocation recovery calls. The body bound is 6,184 bytes, the entry peak is 6,192 bytes, and the unchanged policy requires 22,672 / 65,536 bytes. Producer and independent root saved replays each verify four builds and export paths, reject 62 altered records, and block four execution probes without new target, getter, compiler or library execution.

The original author's selected guard checks admitted eight altered control-flow/parameter examples. The published repair binds complete source bytes to exactly four templates and rejects all eight examples plus the full 20-case structural suite. All four generated HIA/ABI variants and the source lock remain byte identical. Native and saved-replay reports retain the original frozen author/input identities; no replay against changed author bytes is claimed.

Rational has 20 source files and eight evidence files. Its 1,485,596-byte archive binds 356 logical files and 171 unique payloads. Complete post-publication comparison read all 28 remote files, including every archive byte: 2,756,211 bytes matched. See the [component contract](native-linux-rational-v1.md) and [retained evidence](../validation/native-linux-rational-v1-20261228/README.md).

The reciprocal component and its complete qualification are published in [6a524085](https://github.com/TrillionniumFoundation/HeptaKernel/commit/6a524085989e5029d0ada56cccd2310ae106eebe). Its 8,604 ordinary calls and 66 two-call pipelines give 8,736 correct HIA calls; three incorrect witnesses bring the total to 8,739. The C wrapper and getter each run 8,739 times, observing 6,360 original entries and zero WARN requests; 52,434 attempt/return events are retained. Each pipeline passes the actual HIA builder return to HIA divide and the actual C builder return to C divide. The independent model does not replace either returned descriptor.

Reciprocal saved readers each verify four builds and twelve export paths, reject 75 altered records, and block four execution probes with no new compiler, target or library calls. Its required stack budgets are 11,440, 8,176 and 13,264 bytes under the unchanged 65,536-byte policy. All 62 qualification inputs stay frozen. Kernel warning delivery and default runtime adoption remain open.

Reciprocal has 22 source files and eight evidence files. Its 1,081,236-byte archive contains 355 logical files and 180 distinct payloads, with 12 complete original process bindings. The public archive verifier and independent root invocation read every member without extraction or target execution. Complete post-publication comparison read all 30 remote files and matched all 2,483,966 bytes. See the [component contract](native-linux-reciprocal-div-v1.md) and [retained evidence](../validation/native-linux-reciprocal-div-v1-20261228/README.md).

## Multiply-add-divide source publication and native qualification

The three full-u64 generic LP64 adapters are published as source in [7bf635d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/7bf635d2f0cf70bbdac3853049dfb46809346b84). This batch adds 22 files: HIA, its exact-template author and ABI, original Linux C and headers, closed host shims, and independent integer cases. All 126,648 remote bytes matched the complete original texts. That original source-only batch remains distinct from the later actual native campaign and two passing saved replays. [cbe3f606](https://github.com/TrillionniumFoundation/HeptaKernel/commit/cbe3f606e3b85b3c64b6a20c466e6b6a27ddca29) now publishes the complete retained native evidence.

For a positive divisor, the result is the exact 128-bit numerator divided by the u64 divisor, saturated at U64MAX. The three addends are c, zero and d-1. A zero divisor is refused before original entry. U64MAX also represents valid exact and saturated outputs, so admission is recorded from d>0 and the original C getter independently of the return value.

The pure catalog contains 9,813 unique argument tuples: 9,325 positive-divisor cases and 488 refusals. It includes 330 valid exact-maximum outputs, 2,154 valid saturated outputs, 34 fixed literals, and three distinguishing incorrect-source witnesses. The primary model uses unbounded integer multiplication/addition/division. The author binds four complete source templates and rejects 20 altered sources.

The independent snapshot began with 41 fixed baseline files. Compiler qualification required eight more verified files; the native helper subsequently required the separately pinned prelink24 source, bringing the full input snapshot to 50. The workspace has no .git directory and is not a complete clone. Each stage and the earlier clone failures remain retained.

Build r1 completed two identical subject compilations and retained a 6,288-byte object before failing on the missing prelink24 source. Gate compilation, subject loading and subject calls were zero. Its report and complete process record are retained. The missing source was copied only after matching its original lock and fixed Git identity; no helper, lock, compiler or acceptance threshold changed.

Build r2 passed with two subject compilations and one gate compilation. Its subject object matches r1. It has 4,408 text bytes and 992 metadata bytes, with no subject library load or subject function call during this build.

| Mul/add/div export | Body stack bytes | Required policy bytes | Fixed budget |
| --- | ---: | ---: | ---: |
| native_linux_mul_u64_add_u64_div_u64_v1 | 2,968 | 13,024 | 65,536 |
| native_linux_mul_u64_u64_div_u64_v1 | 3,736 | 15,328 | 65,536 |
| native_linux_mul_u64_u64_div_u64_roundup_v1 | 3,768 | 15,424 | 65,536 |

The actual native campaign reuses the unchanged successful r2 build. It records 9,813 correct HIA calls and three incorrect-implementation calls, 9,816 C-wrapper and 9,816 getter calls, 9,328 observed original-algorithm entries, and 58,896 attempt/return events. The exact actual C dependency set contains 15 files. The fixed zero upper getter word is not a WARN-request counter.

Both saved replays pass four static builds, twelve export paths, seventy malformed-record refusals and four execution-blocking probes, with zero new compiler or target calls. An original JSON set-comparison TypeError was corrected by one set/set-to-sorted/sorted line in a separately identified reader. The original 74 native input files, original native report, failed replay reports and old reader remain unchanged. The final staged canonical reader is the separately qualified corrected version.

The package reader has verified all 457 retained logical files and 250 unique payloads, including 36 complete process bindings. Its 15,496,360-byte archive has SHA-256 c8c82f03a7b17da7cb2d87203fc413b9df749d52694f26ec73b1a5100f56588c. The complete publication has 36 files and 23,226,839 bytes, all read back in full at the published commit. The archive is split without recompression into 9,000,000-byte and 6,496,360-byte segments because a single base64 Git request exceeded the connector request-size limit. The manifest verifies both segment hashes and the reconstructed complete archive; neither transport segmentation nor publication reruns native qualification. The earlier failed imports, missing-input observations, exact original-byte recoveries and failed archive packaging attempt remain retained.

## Scaled decimal parsing

The two bounded HIA exports are source-published in [dde81f2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/dde81f22bb9c10720e69dcb4d22ce198226e72f2). All 22 files and 289,623 remote bytes were checked in full. This historical SOURCE_ONLY event remains separate from later native qualification.

The complete 31,865-byte source preserves the low32 scale projection, fractional truncation, original error precedence, first-NUL input boundary and unchanged error output. The source interpreter passed 4,505 ordinary cases and three incorrect-source witnesses. Native execution then independently passed the same 4,505 ordinary cases and detected three separately compiled incorrect variants.

The actual native result records 4,508 HIA calls, 4,508 C-wrapper calls and 4,508 getter calls; 4,436 original-algorithm entries; 13,524 aggregate entry calls; 27,048 events; and 18,032 independent guarded allocations. Its actual C dependency set has 31 files. All 64 input/output alignment pairs occur. All 3,774 ordinary error/refusal returns retain their complete outputs; 731 successes change the output.

Both exports in all four actual builds have body/entry/policy stack values of 10,792 / 10,800 / 36,496 bytes under the unchanged 65,536-byte limit. The correct build was reused by the campaign. Across four builds there are eight subject compilations and four gate compilations; the original C reference is compiled once.

Producer and independent saved replays each read 333 complete inputs, recompute four builds and eight export paths, reject 115 malformed records and pass four execution-blocking probes, with zero new compiler, target or library calls. The original native report SHA-256 is 8cfcae6cc632cf0d9bbc57d08ab98cbfb5e3817cb9aa45c0ae0c42987f011f3c. Complete retention has now passed: 649 logical files, 251 unique payloads and a 3,437,228-byte archive with SHA-256 425db5e91ae54d837454a5a9fe89162cfd7a87f34b8e99740fb57491b8793e47. The complete retainer source, fixed retention plan, process streams, 47 source files and eight evidence artifacts were reviewed; all archive members were read. [c1e8ab85](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c1e8ab8511c2f8c2dd6b84a9be61b0540f066296) publishes all 55 final files. The complete 12,960,015 remote bytes were read back and compared, including the 3,437,228-byte archive. Its 34 changed paths comprise 33 additions and the final module documentation; the earlier source publication remains separately identified. Protected-page qualification, guest execution and default-runtime adoption are not established.

## UUID/GUID validation and parsing

[5348be2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5348be2ba7d9f8edcb1a3f2a5c5b63d87f9ecbde) publishes 32 complete source/fixture files, totaling 196,659 bytes, all independently read back and compared. The three HIA exports validate a 36-byte prefix, parse UUID wire order, or parse the GUID field permutation. Parser output covers the first sixteen bytes; errors and ignored suffixes preserve the complete output root.

The 8,128-byte HIA source has five functions and 23 blocks. It composes the exact renamed body of the previously published hexadecimal helper. The author checks four complete templates and rejects 23 malformed sources. Independent models use whole-prefix syntax and grouped integers, with separate struct-layout checks and complete original ctype/KUnit data extraction.

The actual source interpreter passes 13,951 ordinary cases and three incorrect-source witnesses: 9,815 validator, 2,068 UUID-parser and 2,068 GUID-parser ordinary interpretations. It retains sixteen complete inputs and four exact interpreted templates. The maximum observed source depth is four, with 68 input loads and sixteen output stores. These remain the distinct source-interpreter observations. The later native campaign and machine stack results are recorded separately below.

The raw short KUnit C-string root is a shape refusal; a separately padded root preserving its original NUL is an admitted syntax failure. The C fixtures preserve that distinction and observe original final output on errors. The actual depfile-verified C build uses nineteen files: three complete original C files, three original headers, twelve explicit shims and the wrapper. Its aligned local output is initialized from the caller prefix and unconditionally copied back, including on errors.

The public native campaign passed 13,951 ordinary cases, 72 alignment/geometry cases, nine same-allocation success/failure/recovery calls and twenty-five protected-page calls: 14,057 correct HIA calls. Three separately compiled incorrect variants were detected, giving 14,060 HIA, 14,060 original-C wrapper and 14,060 immediately paired getter calls. There are 13,909 observed original API entries, 84,360 attempt/return events and six separate between-call input updates. All 36,520 allocations or mappings, 84 bound inputs and 412 native artifacts remain recorded.

The twenty-five isolated protected children exited normally. Nine cases use admitted resident views; sixteen separately labeled raw-ABI negatives require shape refusal with inaccessible data pages. They do not claim huge resident captures. Complete accessible pages total 352,256 bytes before and after; inaccessible guards are not claimed read.

| UUID/GUID export | Body bytes | Entry-inclusive bytes | Required policy bytes | Unchanged limit |
| --- | ---: | ---: | ---: | ---: |
| Validator | 2,440 | 2,448 | 11,440 | 65,536 |
| UUID parser | 5,160 | 5,168 | 19,600 | 65,536 |
| GUID parser | 5,160 | 5,168 | 19,600 | 65,536 |

Across four builds, eight subject and four admission-gate compiler invocations were recorded; the original C library was compiled once. Both actual saved-result replays pass four builds, twelve export paths, 154 malformed-record refusals and four execution-blocking probes. Each binds 526 input identities and four pinned static decoders, with zero new target, target-library or compiler calls. The original native report is 212,642 bytes, SHA-256 d4af2b0fe9c66aa06a03ebac053f7f87727a285230b632e1a8d81212ae246f09.

The final native documentation and original process receipts are retained. The reviewed data-only retainer produced a 4,053,168-byte archive and read all members, preserving 703 logical files in 344 unique payloads. [96dcfac1](https://github.com/TrillionniumFoundation/HeptaKernel/commit/96dcfac1fdd396935a1687491fcdcc7c8ea7a3b7) publishes all 45 files and 9,447,622 bytes. Every candidate path was completely read back and compared: 43 through complete text API reads and two through fixed-commit public GET with direct local byte comparison, SHA-256 and Git identity. The initial large process-record blob GET transport error remains retained. UUID generation, EFI integration, guest execution and default-runtime adoption remain separate obligations.

## Command-line scalar parsing

The new ordinary memparse/get_option composition has 19,293 HIA source bytes, nine functions, 74 blocks and two exports. The complete-template author passes four templates and rejects 35 altered sources, including nineteen independent typed-parser refusals. Root source/ABI/lock, independent case and evaluator review has completed. [ae6cea15](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ae6cea15772e17872bd7b92c451bfc6a5f86db61) publishes 26 source/fixture files; all 447,379 candidate-commit bytes were independently read back and compared with the local files and both content hashes. The subsequent native campaign, both saved-result replays and complete archive retention have passed. [e6da670f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e6da670fa92889f472380c70f9ee2156a831b740) publishes the complete native qualification.

Both entries require an actual resident 1..4,096-byte input with first NUL and an exclusive disjoint 16-byte output. memparse retains base-zero integer parsing, saturation and K/M/G/T/P/E suffix cursor behavior. get_option retains optional minus, low32 integer conversion, comma/range cursor effects and conditional output writes. A complete digit-end scan precedes the saturated value calculation, preserving cursor consumption after overflow. Complete original sources and two exact vsprintf function regions are pinned. The actual C comparison compiles three whole original files and those two regions, not the whole vsprintf translation unit.

The actual source interpreter passed 6,381 ordinary cases (2,683 memparse and 3,698 get_option) plus three wrong-template witnesses, with 12,768 attempt/return events. It preserved all 337 refused outputs and matched the independent model on 6,044 admitted cases. Twenty-five source/data inputs are bound. The maximum observed source path used 225,532 steps, 12,289 input loads, sixteen output stores and depth three. These are separate source observations and are not counted as original-C or native executions.

The host-reference preparation retains three whole original C files, five original headers, fourteen shims and two exact vsprintf function regions: twenty-five actual depfile-verified C inputs including the wrapper. Root review corrected one observation condition before compilation. When an integer result is requested, the initialized local int is now copied back even for empty input, exposing original final writes while preserving correct empty-input bytes. Old wrapper/lock/documentation r1 and the precise r2 change remain retained; HIA, ABI, model, original source and compile/link thresholds did not change. The final native harness and both saved readers bind the corrected wrapper and all 97 unchanged runtime inputs.

The actual campaign passed 6,381 ordinary cases, 96 geometry cases, ten reuse calls and 37 protected calls: 6,524 correct HIA calls. Three independently compiled incorrect implementations add three observed witnesses, giving 6,527 HIA/wrapper/getter calls each. Original algorithm entry counts total 6,132; the 19,581 combined entries produced 39,162 attempt/return records plus seven separate reuse-input updates. There are 26,080 independent allocations or mappings and 539 native artifacts.

The 37 host children all exited normally. Thirteen cases use admitted resident views; twenty shape/flag negatives require no data access, and four missing-NUL raw negatives require no output access. All 606,208 accessible mapped bytes were observed before and after. Inaccessible guard bytes were not claimed read.

| Scalar export | Body bytes | Entry-inclusive bytes | Required policy bytes | Limit |
| --- | ---: | ---: | ---: | ---: |
| memparse | 4,344 | 4,352 | 17,152 | 65,536 |
| get_option | 5,000 | 5,008 | 19,120 | 65,536 |

All four builds have these bounds. Across them, eight subject and four admission-gate compiler invocations were retained, plus one original C compilation. Both saved-result replays passed 180 malformed-record rejections, four builds, eight export paths, four execution probes and 666 read-input identities. Each actually ran four pinned static decoders and no new target/compiler/target-library/protected-child calls. The original native report is 311,813 bytes, SHA-256 a0ecb913e14ac9387bb85d1f68180bebe084e8e5418c0d5541b226ec750afecf. Final native documentation and complete actual process receipts are retained. The reviewed r4 retainer corrects the missing tarfile import with an exact nine-byte change; earlier source and preparation failures remain recorded. The package and independent archive reader passed with complete terminal streams. Every archive member was read: 1,198 logical files, 530 unique payloads, 75,490,704 logical bytes and a 5,689,776-byte archive with SHA-256 09bbc6ad93370af7ba87d8cc306b014e758f19654ca17050337c2be16ca5d348. All 97 native runtime inputs remain unchanged. [e6da670f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e6da670fa92889f472380c70f9ee2156a831b740) publishes all 50 source files and eight evidence artifacts. All 58 complete files, totaling 15,189,448 bytes, were fetched at the exact candidate commit and compared byte for byte and by SHA-256/Git identity before main advanced. The original 26 complete durable jobs and the separately identified historical UNKNOWN data-writer state are retained.

[728a6c96](https://github.com/TrillionniumFoundation/HeptaKernel/commit/728a6c966a2c349ad90fccba72168985b71df5ca) publishes the separately scoped get_options range/list HIA module and 28 associated source/fixture files. All 29 complete remote files, 586,942 bytes, were read back and compared. The 25,389-byte HIA source preserves signed32 count and guard wrapping, checked range differences, uncounted array writes, exact cursors and no-input-read negative/one-capacity fast paths. The actual source interpreter passed 5,183 ordinary cases and three wrong-source witnesses, retaining 10,372 events and 28 frozen inputs. Maximum observed execution was 1,071,726 source instructions, 30,709 input loads, 12,264 output byte stores and call depth five; the maximum written offset was 4,095. Root and independent author/model/evaluator reviews passed. The C reference source also passed both reviews, with 27 prospective compiler inputs and complete output-slot copyback. [84cd3b83](https://github.com/TrillionniumFoundation/HeptaKernel/commit/84cd3b83ff912693a70d7c60f941473a6ca8a643) publishes the twenty-one reference files and four reviewed native-harness files. All 25 complete paths and 211,760 bytes were read back at the exact candidate commit. The historical synthetic preflight and its duplicate-label failure remain separately retained; the correction only appends the category to a negative-control label.

The actual native campaign now passes 5,183 ordinary cases, 144 geometry cases, seventeen reuse calls and 44 protected calls: 5,388 correct HIA calls. Three independently compiled wrong implementations add three witnesses, giving 5,391 HIA/wrapper/getter calls each and 4,972 actual original-algorithm entries. The 16,173 combined entries produced 32,346 attempt/return records plus thirteen actual reuse updates. The complete report is 389,334 bytes, SHA-256 eb1dfbb50915274385d47ebc2ac36b47fbe08def8075dd4a7870f90701d5e59a; it binds 102 runtime inputs and 609 artifacts. The original C build's depfile matches all 27 frozen inputs.

All 44 protected children exited normally. Sixteen admit resident parsing views; eight admitted quick paths require no input access; fourteen reject shape/capacity without data access; two reject empty parsing input; four reject missing NUL without output access. All 720,896 accessible mapped bytes were observed before and after. The four builds retain a 9,304-byte body bound, 9,312 bytes including entry, and 32,032 required policy bytes under the unchanged 65,536-byte stack budget. Eight subject and four gate compiler invocations plus one C compilation are recorded.

Both public saved-result replays pass 215 malformed-record refusals, four builds, four export paths, four blocked execution probes and 742 read-input identities. Each runs four fixed static decoders and adds zero target/compiler/target-library/target-child calls. The complete build/native/root-replay process receipts and source-publication receipts are durably retained. A later data-only receipt writer's terminal state remains UNKNOWN after a tool-runtime reset; its completed 881,151-byte file has independently verified SHA-256 ad9e5d30cf5a8df0db73ec521677d675ecd35733350fcf7f206a1e671ad1d128. This does not replace any actual qualification-process terminal record. The reviewed package and independent full-member archive reader passed. [936e3487](https://github.com/TrillionniumFoundation/HeptaKernel/commit/936e3487df7eeee65a4966c04e5d4e5ea09db3a4) publishes 55 source files and eight evidence artifacts. The 8,635,048-byte archive has SHA-256 641de35c9b19a5e1ccad3cb7f698891ad7bb36a5ca81b547e102517c554b676f and retains 1,697 logical files / 720 unique payloads. Every one of the 63 complete candidate files, totaling 22,496,471 bytes, was actually read over HTTP and compared byte for byte, by SHA-256 and by Git identity before main advanced. The complete readback report is 259,592 bytes, SHA-256 3098db9ddeb838e5a4278a957ef056553c13ac253299eaaac3ea3de4b77988cd. Original tool transport failures and a separately disclosed unavailable response remain retained; neither supplies acceptance evidence. Boot integration and default-runtime adoption remain open.

### Subsequent command-line helpers

[66461c4f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/66461c4f5ff9af19bb0da7b19ce9cb6be23348e6) publishes the 18 HIA/model source files; [8c3e7abe](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8c3e7abe3da2df7f9b5cb19f0593fb18108edd56) publishes 38 original-C reference files; [9592a581](https://github.com/TrillionniumFoundation/HeptaKernel/commit/9592a5819efe469c7e988b810f06fbf366c29cd6) publishes the four reviewed native-harness files. Their complete candidate readbacks total 335,198, 378,030 and 145,324 bytes respectively. The 19,338-byte HIA source has nine functions, 63 blocks and 255 instructions. Its independently reviewed historical interpreter completed 5,280 source calls, 10,564 events and four caller updates; this historical source-only result remains distinct from the later native result.

The actual native campaign passed 5,264 ordinary calls, 128 geometry calls, thirteen same-allocation calls and 43 protected calls: 5,448 correct HIA calls plus three wrong-implementation witnesses. HIA, C wrapper and getter each ran 5,451 times. The original-entry counters total 5,312; the combined 16,353 entries produce 32,706 attempt/return events and four caller-update events. The native report binds 108 source inputs, 609 artifacts and 21,772 independent allocations. Its 403,056 bytes have SHA-256 09b0e36f5c779b61fc6448da84b79a004bdc95c79b137eb59d4aed7467958472.

Actual C compilation consumed exactly thirty retained dependency files and exported only the two wrappers and observation getter, with no undefined imports. The correct parse/next entry peaks are 3,280 / 5,152 bytes; required policy budgets are 13,936 / 19,552 under the unchanged 65,536-byte limit. All 43 protected children completed normally; 172 mappings retain 704,512 accessible-page bytes before and after. The cases distinguish sixteen admitted resident calls, 21 shape/no-access probes, four first-NUL failures with the second root inaccessible and two second-NUL failures. Inaccessible guard bytes are not claimed observed.

Both public saved-record replays pass. Each reads 747 exact inputs, recomputes four builds and eight export paths, rejects 380 malformed records and performs four pinned decoder processes plus four execution-refusal probes. They add no new HIA/C/getter/compiler/target-library/target-child calls. The producer report SHA-256 is 18e29e4869523824456cfc4111ad8ec1ec20162088142341bdd28d8e1ee2092f; the independent root report SHA-256 is a838acc0e97f3790c81d4e71a8804e60605a25e33d5519a8680edfd620805e58. [c00d745a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c00d745a68155e8c52664f46c68f7bee31a76f3b) publishes all 74 source/evidence files. Root read every complete remote file at the exact candidate, totaling 26,735,046 bytes, before the expected-parent main update. The four archive parts reconstruct 15,826,752 bytes, SHA-256 a3fed080f3db558eae15a5ad5864608b4c29505bb35c9adf1fa6a89a401dc788. The independent whole-member reader verifies 6,693 logical files and 5,914 unique payloads without extraction or target execution. The large original process JSON is delivered losslessly as a 3,844,958-byte gzip with explicit reconstruction metadata; its complete 22,682,959-byte remote expansion equals the unchanged original. The candidate readback report has SHA-256 b4276eca55cba6b77d7b9af7f10f65e2af323e86c36fa8257cb369291fd1b41d. Kernel callers and default-runtime adoption remain open.

### Four bounded string utilities

[e84f12d6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e84f12d69262cdc39b8990a1b2381473333a86a0) publishes seventeen source files, 326,747 bytes, for skip_spaces, strim, sysfs_streq and strreplace. The historical R1 HIA source is 13,656 bytes with nine functions, 58 blocks and 210 instructions. All four use strict complete-u64 lengths and bounded first-NUL admission; the replacement selectors preserve full raw arguments before low-eight-bit projection.

The actual source interpreter completed 3,822 ordinary cases, 21 same-allocation steps and three incorrect witnesses: 3,846 calls, 7,698 events and six caller updates. Independent saved-data review reconstructed every complete post-root from all 349,564 loads and 35,067 stores across 2,723 unique compressed traces. The original sixteen runtime inputs and all seventeen publication sources remained unchanged. The 23,259-byte source report SHA-256 is 6f51170ee62d014f6a95db7b81df5528bac4e9dc42882d414338f2fa9258f08d.

[480bae02](https://github.com/TrillionniumFoundation/HeptaKernel/commit/480bae02e229ee4ffd0d7e2b2dceefce791a7d6a) publishes fourteen additional original-C fixture files, 41,945 bytes. Root and independent complete-source reviews and a data-only preflight pass. The reference binds five exact complete function regions, complete ctype source/header and thirteen planned compiler inputs. For strim, the unchanged original runs at offset one in an actual char[4097] array, making its all-space reverse pointer remain within the same array. Empty input publishes no caller store; nonempty input publishes only the original final terminator byte. The original strim's private-array mutation is not described as a direct mutation of the caller root.

[66f0b7fc](https://github.com/TrillionniumFoundation/HeptaKernel/commit/66f0b7fcca2ecada6a00c9b4f8a12e1296c064d3) publishes the four reviewed native/saved-harness files. The initial formal R1 compile exited 2 before Core gating or target execution. Six retained diagnostic compiles isolated a two-origin view join in sysfs_streq; the exact original module and all failure streams remain preserved.

[98776faa](https://github.com/TrillionniumFoundation/HeptaKernel/commit/98776faa1fb29dcd3c721ca5412d4dde4eacd57b) publishes eight fully read-back R2 source files, 190,077 bytes. The left and right newline tests now use separate blocks, and the author verifies one entry-view origin for every block view parameter across all incoming edges and loop backedges. The precise original source is a rejected regression fixture. The resulting HIA is 13,932 bytes with nine functions, 59 blocks and 215 instructions; the other eight function bodies and original C inputs are unchanged. Its new source interpretation passes all 3,846 calls, 7,698 events and six caller updates.

The actual R2 native campaign passes 3,822 ordinary, 264 geometry, 21 same-allocation and 67 protected cases: 4,174 correct HIA calls plus three incorrect witnesses. HIA, original-C wrapper and getter each execute 4,177 times. The 3,906 observed original-algorithm entries remain distinct from 12,531 combined native entries, 25,062 call events and six caller-update events. The report binds 84 inputs, 784 artifacts and 11,080 independent allocations; its 456,838 bytes have SHA-256 78428669837bcc8faa54396c099ea65f6d8456054cc6da131501abd4f35c4a90.

All 67 protected children complete normally, with 178 mappings and 729,088 accessible-page bytes retained before and after. The protected cases include 31 resident calls, one empty-strim readonly zero-store call, 25 shape/no-access refusals, six readonly first-NUL refusals, two first-NUL refusals with the second root inaccessible and two second-NUL refusals. Actual C compilation consumes the thirteen fixed dependencies and yields five exports with no imports. Required stack policies for skip_spaces, strim, sysfs_streq and strreplace are 12,352, 13,456, 13,264 and 11,584 bytes, all within the unchanged 65,536-byte limit.

The independent public saved replay passes over 898 complete inputs, four builds and sixteen export paths, and rejects 494 malformed records. Its four static decoder processes and four execution-refusal probes add no target, C, getter, compiler, subject-library or target-child calls. The 307,500-byte report has SHA-256 9e0792c6d2a5b585a5ce8ff1562c7a6164024db39be012cc0ec123993cd42608. Original process and complete-read receipts are saved. Complete archive publication is being prepared; kernel callers and default-runtime adoption remain open.

### Termination search and destructive token separation

The next ordinary-library module implements strnchrnul and strsep. Its 8,297-byte HIA source contains four functions, 28 blocks and 114 instructions; the typed author binds four complete templates and rejects eleven structural controls, including a real cross-origin loop backedge. The complete source, ABI, independent bytes.find/set model and HIA interpreter have been reviewed. Actual source interpretation passes 56 ordinary cases, twelve invalid-length metadata cases, twelve same-storage calls and three incorrect witnesses: 83 calls with 690 virtual accesses and one caller repair. The 5,373-byte report has SHA-256 fee0b9d51dced4e9a45de6da730d4c784166cdc40f5530325e05e5a53a072d50. Source publication is being prepared. Compiler, original-C, native and guest calls for this module remain zero; its next gate is actual native and original-C qualification.

## Historical input restoration and replay

Three shared disjoint-profile inputs were later found missing. [95ff14b](https://github.com/TrillionniumFoundation/HeptaKernel/commit/95ff14ba594b73361f924f1d75563d85aa5c2c74) first retained their exact historical bytes in a separate directory without modifying the original paths. That record preserves the state at its observation time.

The subsequent ordinary file repair is published in [292caa7](https://github.com/TrillionniumFoundation/HeptaKernel/commit/292caa7ccdc203d3cb2f8e834d25272740dc1288). The first repair restored those three original paths, then failed when qualification encountered a further missing frozen prelink source; its failure and terminal observations are preserved. A complete archive-to-path check then restored fifteen additional missing frozen navigation files. Present files had to match their original identities and were not overwritten. All **299 original navigation closure files** now match the published archive, and the ordinary Python qualification dictionary equals the original successful build.

One invocation of the original guarded public Make saved-record verifier then passed: **four static-build checks, twenty malformed-record refusals and four execution-blocking probes**. It only admitted four exactly bound static disassembler processes and paired process creation; new compiler, subject, Linux C oracle, library-load and guest calls were zero. The frozen author's original identity and original reports are retained; this replay has its own output directory. This records one navigation replay, without claiming additional sort or bsearch replays or resuming any platform-stopped branch. The two exact restoration programs, full before/after identities, successful replay, initial failure and complete process observations are retained in the [repair publication](../validation/historical-navigation-input-repair-20261228-r1/README.md).

## Build efficiency and current work

The original managed-cache initializer/test passed, retained one selected revision and unchanged reports/images, and recomputed the required boot-stack proof. Four readback controls rejected missing, altered, candidate-only and missing-policy proof inputs.

A single unchanged full-verifier cProfile run took 341.028 seconds and recorded 1,226,428,656 calls. Full raw statistics are retained. Its complete 823,070,720-byte tar stream was losslessly recompressed to 3,601,084 bytes without dropping members. See [cache/profile evidence](../validation/native-runtime-cache-v1-20261228/README.md).

The import parsing optimization is now published in [2c03751](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2c037518c65bdb6b97b160597ce753410b2550a0). It caches immutable import-name tuples by complete source bytes while rereading sources and repeating all candidate-file checks. Twelve boundary/freshness suites and seven comparisons with the original closure passed. The original full101 builder and an independent new-process verifier both exited zero; **all 101 complete objects and both ELF files remained byte-identical**. The source inventory changes from 555 to 556 through one new helper and seven expected Python edits.

Three-round component medians were 394.99–436.90 ms originally, 390.26–416.28 ms with a cold cache, and 32.09–32.69 ms warm. Each warm call had 145 cache hits and no misses. The full build took 474.563 seconds and its separate verifier 112.314 seconds on this run. These are distinct measurements; the earlier instrumented 341-second profile is not an end-to-end baseline.

The complete 8,180,904-byte qualification archive is published in [1410770](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1410770d28500de8f5aeee8c27cb482d4b86e44f). Root saved replay passed all 23,061 original files / 755,740,939 bytes, and all 21 distributed source/evidence files matched their complete Git object identities. See the [full qualification package](../validation/verifier-import-cache-v1-20261228/README.md). Runtime102 compatibility is now published in [4ea6b6f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4ea6b6f763134446fd08b1aee4aa6b907555bd7f). The original builder and a separate original verifier exited zero, with all **102 complete objects and both complete ELF files byte-identical**. The source inventory changes from 571 to 572 through the same helper and seven reviewed Python changes. Build and verification times were 644.922 and 216.055 seconds; no matched uncached 102 timing was taken, so this result establishes compatibility without an overall 102 speedup claim.

The first 102 attempt failed on original absolute-path binding to a configuration report from another root. That failure is retained. Running the original configuration producer in the optimized root supplied 246 production and seven incorrect-variant ordinary calls, with 16 HIA compilations and eight prelinks. Its 253 saved observations preserve 31,590,624 complete before/after bytes. The root archive reader checked all 1,600 logical files / 101,971,097 bytes and complete retained objects/images. This reader does not execute the original oracle or static proof CLI; the successful original CLI exits are retained separately. No guest run or default installation is counted. The shared primitive verifier is absent from the original 101, rebuilt 101, original 102, rebuilt 102 and configuration source inventories; this result cannot qualify unrelated changes to that file. See [runtime102 qualification](../validation/verifier-import-cache-runtime102-v1-20261228/README.md).

## Current103 pathname controls

The complete 103 static capsule is published in [96caca9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/96caca9bdb36c147431946ec6ba626b8ae8c9e4c): it preserves the original 101 full object prefix and appends two ordinary HIA objects. Its 98 source/oracle tests, 29 transport bindings, 25 observer calls and four complete stack proofs passed. Root independently ran the original transport verifier and compared every archive member. See [static capsule](../validation/disk-init-path-stat-root-current103-native-static-20261228-r1/README.md).

The typed boot argv wrapper repair is published in [9153427](https://github.com/TrillionniumFoundation/HeptaKernel/commit/91534275502ffaf9ee12638879c272a1ea46b98b). Each complete successful cohort retains five positives, 48 refusals and 42 GNU assembler invocations. The producer ran a build and full replay; root independently repeated the public Make replay. All original controls, exact source binding and complete canonical artifact comparisons remain. The earlier failed wrapper and its successful child are retained separately. See [boot controls](../validation/disk-init-path-stat-root-current-boot-v2-20261228-r1/README.md).

The syscall/fault typed-array repair is published in [1d133ee](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1d133eee781d09370ab0eade9a65f7102d438b31). It accepts strict patch arrays and program-header change arrays only at their original artifact names; ordinary reports remain object-only, and duplicate keys/nonfinite values remain errors. The complete original comparison function differs by one decoder call. Each producer build and full replay passed 57 syscall and 40 fault refusals: 97 unique cases and 194 successful observations. Root independently repeated both complete public Make cohorts, adding 97 observations. The original two failed parents and their 97 child PASS refusals remain separate. All 2,716 regular archive members / 1,886,772,912 bytes and all 16 publication blob identities passed independent root comparison. See [syscall/fault controls](../validation/disk-init-path-stat-root-current-stack-v2-20261228-r1/README.md).

The unchanged frozen current103 baseline retains:

| Static path | Actual static peak bytes | Required policy budget | Reserved bytes |
| --- | ---: | ---: | ---: |
| boot | 20,272 | 64,912 | 65,536 |
| syscall | 61,200 | 187,696 | 262,144 |
| fault | 3,984 | 16,048 | 16,384 |

The rule remains three times the static peak plus 4,096 bytes. This frozen boot result leaves 624 bytes of policy-budget slack, allowing only 208 extra peak bytes. Its critical path is ordinary exec start/fetch followed by **ext2 readonly pathname resolution and stat/read** in src/ext2_readonly.hepta. The earlier ELF-parser label was inaccurate; the original numerical proof is unchanged. The path-stat helper itself is outside this boot path.

The separate [complete compact-parser static composition](ext2-readonly-compact-current103-v1.md) is published in [8bf575c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8bf575cc552b6fb35a7f746170d9c6ba866734b5), with [complete evidence](../validation/ext2-readonly-compact-current103-static-20261228-r1/README.md) in [d7045c5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d7045c52aaf968bec6d9680e3480d42c002c8362). Only native slot 27 changes. The other **102 full objects**, their order, original observer, final profile metadata and all **174 native relocations** remain fully bound. The original and compact public-name adaptations are each compiled twice and match their qualified ordinary machine text. Original complete static gates run unchanged.

| Complete boot measurement | Frozen current103 | Compact candidate |
| --- | ---: | ---: |
| Entry-inclusive peak | 20,272 | 19,984 |
| Required policy budget | 64,912 | 64,048 |
| Reservation | 65,536 | 65,536 |
| Policy-budget slack | 624 | 1,488 |
| Additional peak room under policy | 208 | 496 |

The full graph gains 288 peak bytes; its bottleneck moves to ext2_vfs_import. The standalone parser's larger reduction does not transfer directly to the complete boot peak. Producer and independent root public Make saved verification both pass. Independent root artifact review compares all **725 archive members / 35,044,359 bytes**, the complete 1,567,300-byte archive, all three complete losslessly compressed reports, and the actual terminal receipts. Exact frozen current103, compact ordinary evidence and toolchain dependencies remain required; this static layer does not create a self-contained full runtime.

These are static-control results. Native owner calls, guest executions and default-path adoption remain zero. Original gates bind absolute paths; the static and control capsules require the exact frozen 101, qualified 13-profile toolchains and current103 image/transport trees.

## Current component state and open work

| Work | Verified state | Next boundary |
| --- | --- | --- |
| Capture to compact private preparation | Source and complete evidence published; 229 actual ordinary calls, independent record review, full static/saved replay, portable replay and archive review pass | Actual owner/transport/default adoption remains open; related platform-stopped work stays stopped |
| Compact ext2 readonly entry | Source, all 952 actual ordinary call observations and independent saved replay published | Default runtime adoption remains open |
| Compact parser in full current103 | Source and complete static evidence published; 102 retained objects and all 174 relocations bound; original full gates and independent root replay pass | Separate runtime/default adoption qualification remains open |
| Native integer sorting | Source, actual native campaign, public saved replay and complete independently reviewed evidence published | General callback/record interfaces and callers remain separate work |
| Native integer binary search | Source and complete evidence published; 10,315 correct calls, 8,962 actual C calls and independent full archive review pass | Runtime adoption and callback comparators remain open |
| Red-black tree navigation | Six readonly exports, complete native evidence and independent source review published; 17,405 correct calls and 12,311 actual C calls; strict author self-check and restored-input saved replay pass | Balance repair, RCU and runtime adoption remain open; the platform-stopped mutable branch remains stopped |
| Native unsigned integer powers | Source and complete original-C qualification published; 3,145 correct calls, 3 incorrect calls, both guarded saved replays and full archive/readback pass | Kernel callers, default adoption and architecture ABI qualification remain open |
| Native fixed-point logarithms | Both entries and complete original-C qualification published; 5,518 correct calls, exact loaded table and warning requests observed; both guarded replays pass | Actual kernel warnings, callers and default adoption remain open |
| LP64 rational result pairs | Source and complete evidence published; 7,049 correct HIA calls plus three incorrect witnesses; 7,052 C wrapper/getter calls each and 6,858 observed original entries; both saved replays and complete remote file comparison pass | Kernel caller adoption and original two-output-pointer aliasing remain separate obligations |
| Reciprocal value, divide and advanced value | Three exports and complete evidence published; 8,736 correct calls, three incorrect witnesses, 66 actual builder-to-divide cases and both saved replays pass | Kernel callers, actual WARN delivery and default adoption remain open |
| Multiply-add-divide | Source and complete evidence published; 9,813 correct calls, three incorrect witnesses, both saved replays and full 36-file remote comparison pass | Kernel callers and default adoption remain open |
| Scaled signed/unsigned decimal parsing | Source and complete native evidence published; 4,505 correct calls, three wrong variants, both 115-control replays, complete archive and all 55 remote files verified | Kernel callers, protected-page qualification and default adoption remain open |
| UUID/GUID validation and parsing | Complete source/native evidence published; 14,057 correct native calls, three incorrect variants, both 154-control saved replays and all 45 publication readbacks pass | Kernel caller adoption, UUID generation and EFI integration remain open |
| Command-line scalar parsing | Complete source/native evidence published; 6,524 correct native calls, three incorrect witnesses, both 180-control saved replays and all 58 publication files fully verified | Kernel callers and default runtime adoption remain open |
| Command-line integer lists and ranges | Complete source/native evidence published; 5,388 correct HIA calls, three incorrect witnesses, both 215-control saved replays and all 63 complete publication files verified | Kernel callers and default runtime adoption remain open |
| Command-line parse_option_str/next_arg | Complete source/native evidence published; 5,448 correct calls, three incorrect witnesses, both 380-control saved replays and all 74 complete publication readbacks pass | Kernel callers and default-runtime adoption remain open |
| Bounded string utilities | Complete 47-file source/native evidence published in batch 73; 4,174 correct native calls, three incorrect witnesses, actual stack/dependency qualification, independent 494-control saved replay and complete remote readback pass | Kernel callers and default-runtime adoption remain open |
| Bounded string-token search and cursor | Complete 46-file source/native evidence published in batch 77; actual 163-call campaign, sole independent 418-control replay, full archive and remote byte comparison pass | Kernel caller qualification and default runtime adoption |
| Bounded IPv4 in4_pton | Complete 55-file source/native evidence published in batch 83; all 1,201 actual HIA calls, the independent 431-control public replay, full archive and complete remote readback are retained | Kernel caller qualification and default runtime adoption |
| Legacy IPv4 in_aton | Complete corrected R2 source/native/replay evidence published in batch 88; all 52 candidate files fully read and byte-compared | Kernel callers and default runtime adoption |
| Base64 encoding and decoding | HIA and original-C source published in batches 79 and 81; all 9,057 source calls and exact byte traces checked | Native-harness review was platform-stopped, remains incomplete and is not retried |
| Bounded glob_match | HIA/source qualification and original-C reference preparation published in batches 84 and 85; 758 source calls passed | Native qualification, kernel callers and default runtime adoption |
| UCS-2 length and UTF-8 helpers | Five HIA exports and all 3,163 source calls published in batch 86; 28 malformed sources rejected | strscpy warning semantics, native qualification and kernel integration |
| UCS-2 comparison | Complete 1,978-call source qualification and 16 shared-backend cases published in batch 87 | Original-C bridge, native qualification and kernel integration |
| UCS-2 strscpy | Fixed-source copy/diagnostic contract reviewed; no implementation or qualification | Exact bounded write-prefix policy, real configuration-specific warning state and caller integration |

The capture adapter checks the current return before READY, binds the whole raw frame and captured window, and compares full 64-bit generation against an expected value independently obtained from the same actual owners snapshot at offset 272. Both high-32-bit generation mismatches are refused. A three-call same-allocation sequence records success, current-number refusal preserving an old READY packet, and recovery; the failed call cannot consume old READY.

The compact preparation preserves all 22 original helper bodies and all 11 downstream provider objects. The thirteen-object adapter-to-compact chain has a 20,168-byte export bound plus an eight-byte entry return, requiring 64,624/65,536 bytes and leaving 304 extra peak bytes. Its 89 compact calls preserve 91,514,784 before/after root and guard bytes equal to the original observations. The upstream 25 captures use a separate three-HIA graph with an explicit C transport double, followed by 115 adapter calls including 84 binding mutations and six ordinary provider variants. Saved replay checks all 229 calls, 2,185 complete dependency files and 23 evidence alterations with target execution blocked. The fixed portable extractor also rejects 11 malformed path catalogs before any filesystem mutation; the original producer and archive remain separately identified. This adapter-export proof still does not establish a single complete kernel-owner/callback stack.

A later separate single-entry composition linked 16 HIA objects and one ordinary transport double, but the original stack gate rejected its 29,376-byte peak and 92,224-byte requirement against the unchanged 65,536-byte limit. New subject calls were zero. The platform then terminated that task for a possible cybersecurity risk; related ownership/planner compaction was stopped and not retried. Its source is unpublished, and its failure diagnostics remain separate from the qualified adapter result.

Automatic platform review also rejected the owned-uname guest action and the privileged exec-terminal/image-publication action. Those actions were not retried. Actual image publication and owned guest qualification remain open.

A fourth, separate mutable-tree root/link/replacement qualification task was terminated by the platform for a possible cybersecurity risk. Its initial build had already failed on missing shared qualification inputs before compiler invocation. Its unqualified local source remains unpublished; compiler and target calls are zero, and the stopped task was not retried. The later historical read-only navigation file restoration did not resume this task.

## Whole-Linux acceptance boundaries

The actual task owner must connect capture, pathname/image selection, private planning and publication, with full callback-stack and failure/recovery qualification before default adoption.

General process/scheduler, fork/wait, signal/futex, SMP/RCU, memory-management, page-cache/reclaim/NUMA/IOMMU, VFS permissions/links/mounts/durability, network, security, architecture and driver obligations remain. Applicable pinned upstream suites and unmodified Linux workloads must pass on one exact candidate with complete HIA target provenance.

Saved replay adds zero new native calls/guest boots. C transport success is not privileged execution. Component scope is not full Linux completion. This record does not claim 40 hours of continuous operation.

| Gate | Current state | Acceptance |
| --- | --- | --- |
| scope-source-inventory | IN_PROGRESS | Enumerate every tracked path, every arch ABI, Kconfig symbol, exported UAPI and driver ID at the fixed commit. Bind the inventory to a full tree digest; no truncated recursive tree accepted. |
| hia-target-purity | IN_PROGRESS | Every executable target section has HIA provenance. No C/Rust/assembly implementation, generated raw-byte payload, hidden interpreter or foreign runtime in the kernel. Host tools are recorded separately. |
| hia-machine-semantics | IN_PROGRESS | Verified privilege, exception entry/return, port I/O, MMIO, atomics, fences, SMP ordering, executable/data sections, static storage, address-space access, relocation and freestanding calling-convention support. |
| reproducible-build | IN_PROGRESS | Pin HIA/toolchain/linker inputs, source revision, config, architecture, host tools and artifact hashes. Independently rebuild the exact candidate without network/runtime downloads. |
| boot-platforms | IN_PROGRESS | Firmware/boot protocol entry, mode transition, CPU setup, memory map, page tables, exception recovery and clock initialization verified on declared emulator and hardware matrices. |
| memory-management | IN_PROGRESS | Reserved memory, ownership, allocation/free, page faults, copy-on-write, page cache, reclaim, swap, NUMA, hotplug, OOM, DMA/IOMMU mappings and permissions verified under faults and concurrency. |
| scheduler-processes | IN_PROGRESS | Preemption, SMP, timers, context switches, FPU/SIMD state, clone/fork/exec/wait, signals, restart semantics, affinity, priorities and accounting verified. |
| linux-user-abi | IN_PROGRESS | Every native and compat syscall entry, errno, structure layout, alignment, ioctl, netlink, procfs/sysfs interface and vDSO contract mapped to independent differential tests. |
| vfs-filesystems | IN_PROGRESS | Path resolution, permissions, symlinks, rename/unlink, mount namespaces, caches and all filesystem families mapped; persistent filesystems pass crash/durability and corruption checks. |
| block-storage | IN_PROGRESS | Discovery, I/O queues, partitions, flush/barrier, discard, hotplug, timeout and error recovery work with real or emulated devices. |
| networking | IN_PROGRESS | Sockets, protocol states, packet parsing, routing, netfilter, namespaces, congestion, checksums, timeouts and hostile-packet tests verified against an independent peer/oracle. |
| drivers-platforms | IN_PROGRESS | Driver inventory includes driver/config IDs and hardware IDs, initialization, I/O, shutdown, suspend/resume, DMA, IRQ and failure-recovery acceptance. |
| security-isolation | IN_PROGRESS | Credentials, capabilities, LSM, seccomp, namespaces, cgroups, key management and user/kernel separation tested with negative unauthorized-access cases and resource exhaustion. |
| concurrency-ordering | NOT_IMPLEMENTED | Interrupt/SMP races, preemption, lock ordering, RCU, atomics, barriers and device ordering checked using independent litmus/torture tests and documented HIA semantics. |
| upstream-test-compatibility | NOT_IMPLEMENTED | Run selected then complete applicable kselftest and LTP manifests and subsystem suites on reference Linux and HeptaKernel. Preserve all expected IDs, failures, skips, unsupported and timeouts separately. |
| whole-system-workloads | NOT_IMPLEMENTED | Boot a userspace distribution, run unmodified executables and development workloads, exercise persistence/networking/reboot and collect resource/performance/long-duration evidence. |
| full-hia-closure | NOT_IMPLEMENTED | All other gates accepted at the same candidate commit; no unresolved source/ABI/architecture/driver obligation; no placeholder/ENOSYS completion credit; independent review and evidence replay. |

## Published batches

| Batch | Commit | Change |
| --- | --- | --- |
| 1 | [88be39f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/88be39fad9d1e21a37185c480d8f904d6545804e) | feat(uname): add HIA initial UTS owner and complete raw-frame route |
| 2 | [e08aac0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e08aac0f83ce8fc4ccb1b00e67a97dff29e2682d) | feat(uname): add disk-init output through owned usercopy |
| 3 | [20d396e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/20d396ee97a823849785b80c28a1a34360502767) | test(uname): qualify real CPL3 syscall capture and return |
| 4 | [b90afb0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b90afb00f848ba798fcb31d0e8042c68bb6113ae) | test(vfs): qualify close_range CLOEXEC across repeated exec |
| 5 | [2949baa](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2949baa4c4277e655268299bce2ee1c3214a99c1) | feat(ext2): use bounded HIA string search in typed openat |
| 6 | [5017a0e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5017a0e513245c8a476f8b38cff18947f3fc4c74) | test(uname): preserve fresh exhaustive native observations |
| 7 | [e1e4fb9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e1e4fb95d217752ccfdef643c3b00bde11dd15a9) | test(vfs): retain current native stat frontier evidence |
| 8 | [026f650](https://github.com/TrillionniumFoundation/HeptaKernel/commit/026f6506e0641e78987004c89e0bdeac288c2a18) | feat(uname): statically bind owned usercopy into the 103-object runtime |
| 9 | [2eeda5e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2eeda5e827171363531b05ee45b366444d7f3f20) | docs(coverage): record bounded uname implementation progress |
| 10 | [bf4c268](https://github.com/TrillionniumFoundation/HeptaKernel/commit/bf4c268cc5e5a120f8741e63fddfceb328659bb3) | feat(exec): add HIA vector scan and private stack preparation |
| 11 | [c65db69](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c65db693b7b5973dd2d4fc9527ffe6a655673126) | test(vfs): retain default runtime close_range execution evidence |
| 12 | [c1a0398](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c1a0398880a8f56b58f4e84d85541c21152ae42f) | feat(exec): bind FD image and startup stack in a HIA private plan |
| 13 | [78a5ac0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/78a5ac074359649ed967ff6dab29e01c2476db37) | build(qemu): restore the retained test binary in a private tool directory |
| 14 | [77e7ad4](https://github.com/TrillionniumFoundation/HeptaKernel/commit/77e7ad4c0c3475e9a82cc47c323f794171f16b1c) | build(exec): expose native private-plan qualification through Make |
| 15 | [18350b9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/18350b9e122c0421acffe547db7861a9565d1346) | test(exec): retain native fetch preparation and ELF page evidence |
| 16 | [b6effa5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b6effa53db7f1ceb28c24eb1908882205846be26) | test(memory): retain native admission startup and frame observations |
| 17 | [06f3911](https://github.com/TrillionniumFoundation/HeptaKernel/commit/06f39115bbc568598c46412eb78d5980b8f5b877) | test(runtime): retain the complete 102-object production configuration matrix |
| 18 | [9d87350](https://github.com/TrillionniumFoundation/HeptaKernel/commit/9d87350a0f2041329a4014c017bcdb670279e8f2) | test(memory): retain anonymous-memory and usercopy native evidence |
| 19 | [787a744](https://github.com/TrillionniumFoundation/HeptaKernel/commit/787a744e486f6680ac049f1b5e49d0ede965dc12) | test(build): retain managed runtime cache and verifier profiling evidence |
| 20 | [06b14b2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/06b14b2c2a46c415b1f863a7ef2572ad47f2471a) | feat(exec): prepare image FD and return-frame changes in ordinary HIA memory |
| 21 | [1abbf8a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1abbf8a64529ae37e73e60f8d256873fa834619f) | feat(exec): capture owned argv and envp into a private HIA window |
| 22 | [e92716e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e92716e1a544462075d7f1bdfec79891428dc5ea) | test(exec): retain same-workspace capture refusal and recovery observations |
| 23 | [1694e0d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1694e0dd81b09d83c8c000ddf722a097bc486c5f) | test(mm): retain all 32580 ordinary zero-reader observations |
| 24 | [2c03751](https://github.com/TrillionniumFoundation/HeptaKernel/commit/2c037518c65bdb6b97b160597ce753410b2550a0) | perf(build): cache immutable import parsing while rechecking source files |
| 25 | [1410770](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1410770d28500de8f5aeee8c27cb482d4b86e44f) | test(build): retain complete import-cache rebuild and byte-equivalence evidence |
| 26 | [96caca9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/96caca9bdb36c147431946ec6ba626b8ae8c9e4c) | test(vfs): retain current103 root pathname static image and complete bindings |
| 27 | [9153427](https://github.com/TrillionniumFoundation/HeptaKernel/commit/91534275502ffaf9ee12638879c272a1ea46b98b) | fix(validation): decode current103 boot argv artifacts with complete replay |
| 28 | [4ea6b6f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4ea6b6f763134446fd08b1aee4aa6b907555bd7f) | test(build): qualify unchanged runtime102 with the import parsing cache |
| 29 | [1d133ee](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1d133eee781d09370ab0eade9a65f7102d438b31) | fix(validation): retain complete current103 syscall and fault control replays |
| 30 | [1764751](https://github.com/TrillionniumFoundation/HeptaKernel/commit/176475152dc686cdf7f6e961010e58d5b9a0071e) | feat(exec): bind actual capture snapshots to compact HIA preparation |
| 31 | [ae56345](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ae56345a2d411c66d0337443dbbcee1cdf9fc086) | perf(ext2): partition readonly entry with exact helper preservation |
| 32 | [774d210](https://github.com/TrillionniumFoundation/HeptaKernel/commit/774d210b0d05b2cbb7955ca430dd8548df9fb412) | feat(lib): add native HIA 64-bit sorting with Linux differential tests |
| 33 | [8bf575c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8bf575cc552b6fb35a7f746170d9c6ba866734b5) | feat(ext2): verify compact parser in the complete current103 static graph |
| 34 | [5850843](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5850843856f56b00f94bae361e4e17cae86cc753) | test(lib): retain complete native sort acquisition and guarded replay evidence (retained evidence; zero new native calls) |
| 35 | [d7045c5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d7045c52aaf968bec6d9680e3480d42c002c8362) | test(ext2): retain complete current103 compact-parser static evidence (retained evidence; zero new native calls) |
| 36 | [05df76c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/05df76c164d82f7576697e29bfd15ca30dbebf1f) | Readonly signed/unsigned HIA bsearch word primitives with actual C differential qualification |
| 37 | [3e8ca5d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3e8ca5d7e91b1af34e42eb2d281f1716c78e56c3) | Readonly bounded HIA rbtree navigation with original Linux C and independent DFS qualification |
| 38 | [d3eaa94](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d3eaa9433cfbd60d0435c80612ade23173f36d63) | Retain complete ext2 readonly compact native archive and independent saved replay (retained evidence; zero new native calls) |
| 39 | [45ba009](https://github.com/TrillionniumFoundation/HeptaKernel/commit/45ba0092c1535683b0c6d9874942d161d9d93d5d) | Retain full native bsearch qualification, archive and independent replay (retained evidence; zero new native calls) |
| 40 | [0910a95](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0910a9568eb0defdb02cd2980dc0423dc46b8db5) | Retain complete frozen ordinary capture preparation archive and guarded replay (retained evidence; zero new native calls) |
| 41 | [95ff14b](https://github.com/TrillionniumFoundation/HeptaKernel/commit/95ff14ba594b73361f924f1d75563d85aa5c2c74) | Preserve exact historical qualification records after missing-input discovery (zero new native calls) |
| 42 | [076c857](https://github.com/TrillionniumFoundation/HeptaKernel/commit/076c857033a21a2e1f66994e8834793f11589d00) | Retain complete native HIA rbtree navigation archive and independent review (zero new native calls) |
| 43 | [8f3f8a6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8f3f8a6a339b0b487afc54242014a70739259f30) | Fix complete block-definition checks in the navigation author with executed regression (zero new native calls) |
| 44 | [292caa7](https://github.com/TrillionniumFoundation/HeptaKernel/commit/292caa7ccdc203d3cb2f8e834d25272740dc1288) | Restore historical navigation input closure and retain the guarded saved replay (zero new native calls) |
| 45 | [a3461b6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a3461b6828416cf33cacc3695d4d522f565b3366) | Implement native HIA unsigned integer powers with complete original-C qualification and retained evidence |
| 46 | [31e9a04](https://github.com/TrillionniumFoundation/HeptaKernel/commit/31e9a04cb66aba80756f50f703e6e2add3c5073d) | Implement both native HIA fixed-point logarithms with exact numerical and warning-request observations |
| 47 | [ec8363e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ec8363e74c5832324e72faa7ca58e149f8bf653f) | Implement native HIA LP64 rational approximation with complete original-C and owned-view qualification |
| 48 | [6a52408](https://github.com/TrillionniumFoundation/HeptaKernel/commit/6a524085989e5029d0ada56cccd2310ae106eebe) | Implement native HIA reciprocal construction and division with complete original-C and actual-pipeline qualification |
| 49 | [7bf635d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/7bf635d2f0cf70bbdac3853049dfb46809346b84) | Publish HIA multiply-add-divide sources and independent integer cases; native qualification pending |
| 50 | [dde81f2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/dde81f22bb9c10720e69dcb4d22ce198226e72f2) | Publish source-verified HIA scaled decimal parsers and independent original test vectors |
| 51 | [5348be2](https://github.com/TrillionniumFoundation/HeptaKernel/commit/5348be2ba7d9f8edcb1a3f2a5c5b63d87f9ecbde) | Publish source-verified HIA UUID/GUID parsers, independent cases and fixed original-C fixtures |
| 52 | [cbe3f606](https://github.com/TrillionniumFoundation/HeptaKernel/commit/cbe3f606e3b85b3c64b6a20c466e6b6a27ddca29) | Qualify HIA multiply-add-divide and publish complete retained native evidence with lossless archive segments |
| 53 | [ae6cea15](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ae6cea15772e17872bd7b92c451bfc6a5f86db61) | Publish HIA memparse/get_option sources, exact original fixtures and independent source interpretation |
| 54 | [c1e8ab85](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c1e8ab8511c2f8c2dd6b84a9be61b0540f066296) | Publish complete scaled-decimal native qualification, both saved replays and verified retained archive |
| 55 | [96dcfac1](https://github.com/TrillionniumFoundation/HeptaKernel/commit/96dcfac1fdd396935a1687491fcdcc7c8ea7a3b7) | Publish complete UUID/GUID native qualification, both saved replays and the fully verified retained archive |
| 56 | [728a6c96](https://github.com/TrillionniumFoundation/HeptaKernel/commit/728a6c966a2c349ad90fccba72168985b71df5ca) | Publish source-verified HIA integer-list/range parser, independent models and exact fixed original fixtures |
| 57 | [e6da670f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e6da670fa92889f472380c70f9ee2156a831b740) | Publish complete command-line scalar native qualification, both saved replays and verified retained archive |
| 58 | [84cd3b83](https://github.com/TrillionniumFoundation/HeptaKernel/commit/84cd3b83ff912693a70d7c60f941473a6ca8a643) | Publish reviewed get_options original-C reference and native harness source |
| 59 | [66461c4f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/66461c4f5ff9af19bb0da7b19ce9cb6be23348e6) | Publish bounded HIA parse_option_str and next_arg source and independent models |
| 60 | [8c3e7abe](https://github.com/TrillionniumFoundation/HeptaKernel/commit/8c3e7abe3da2df7f9b5cb19f0593fb18108edd56) | Publish fixed original-C command-line helper reference sources |
| 61 | [9592a581](https://github.com/TrillionniumFoundation/HeptaKernel/commit/9592a5819efe469c7e988b810f06fbf366c29cd6) | Publish reviewed command-line helper native harness and saved reader |
| 62 | [e84f12d6](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e84f12d69262cdc39b8990a1b2381473333a86a0) | Publish four bounded HIA string utilities with independently reconstructed source traces |
| 63 | [936e3487](https://github.com/TrillionniumFoundation/HeptaKernel/commit/936e3487df7eeee65a4966c04e5d4e5ea09db3a4) | Publish complete native get_options qualification and retained archive |
| 64 | [480bae02](https://github.com/TrillionniumFoundation/HeptaKernel/commit/480bae02e229ee4ffd0d7e2b2dceefce791a7d6a) | Publish original-C string utility fixtures with same-array strim prefix |
| 65 | [66f0b7fc](https://github.com/TrillionniumFoundation/HeptaKernel/commit/66f0b7fcca2ecada6a00c9b4f8a12e1296c064d3) | Publish four string utility native and saved replay harnesses |
| 66 | [98776faa](https://github.com/TrillionniumFoundation/HeptaKernel/commit/98776faa1fb29dcd3c721ca5412d4dde4eacd57b) | Separate sysfs view origins and qualify all four string utilities natively |
| 67 | [c00d745a](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c00d745a68155e8c52664f46c68f7bee31a76f3b) | Publish complete native command-line helper qualification and lossless retained archive |
| 68 | [724cabd0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/724cabd0fac82ddce130a59295d044612ff9389b) | Implement HIA strnchrnul and strsep with owned cursor state |
| 69 | [51b04f24](https://github.com/TrillionniumFoundation/HeptaKernel/commit/51b04f24d8da90edb90ed55ae539ca96f93d503c) | Add fixed original-C string-token comparison |
| 70 | [d79f8098](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d79f80981b952ae78d32ad193e9abad26780ee59) | Add native string-token harness and saved-record reader |
| 71 | [1eb1c678](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1eb1c6783de4d11e9b36ad4ed654dc8b4b861f20) | Implement bounded HIA IPv4 parsing with exact failure end publication |
| 72 | [0ec2cdf1](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0ec2cdf1f7d72ac3d4a94e7c4a69bf2789e0bb5a) | Add fixed original-C comparison for bounded IPv4 parsing |
| 73 | [e4a7f553](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e4a7f5530700eef8b8a389c997da32913ba0185e) | Retain complete native string-util qualification and lossless process evidence |
| 74 | [1ef759a5](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1ef759a5c5ca1184709bf79cd417bb8c37d4b401) | Implement bounded HIA legacy IPv4 conversion with exact signed-byte and wrap semantics |
| 75 | [dad3b2c8](https://github.com/TrillionniumFoundation/HeptaKernel/commit/dad3b2c8c6bfe983e49cd64578aad9a82c3ceb4a) | Publish bounded IPv4 native harness and independent saved-record replay |
| 76 | [a355ed2c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a355ed2c0f7ae75e21f5149b9721c44bd1938729) | Publish fixed original-C legacy IPv4 conversion reference with observable entry marker |
| 77 | [f952d4c3](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f952d4c3c8955a065c6c4cb73f5a5c81fdd6853a) | Publish complete native string-token qualification and lossless original observation archive |
| 78 | [97d82d7e](https://github.com/TrillionniumFoundation/HeptaKernel/commit/97d82d7e9bf68f9f8ce25ce49dee747d51d741bc) | Publish bounded in_aton native harness and independent saved-record reader |
| 79 | [b13626fe](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b13626feb84eb7ce8992e9c6292f3072575eca88) | Implement HIA Base64 encode/decode with bounded buffers and exact prefix semantics |
| 80 | [16cbef94](https://github.com/TrillionniumFoundation/HeptaKernel/commit/16cbef94e89c1f9c881dfe96dee2b122e1c0610a) | Fix private in_aton checked-shift effects and qualify unchanged numeric semantics |
| 81 | [23fefb9c](https://github.com/TrillionniumFoundation/HeptaKernel/commit/23fefb9cbd9b3b4fcdf377e8fe7a06a039489709) | Publish fixed original-C Base64 reference and independent source review |
| 82 | [04670543](https://github.com/TrillionniumFoundation/HeptaKernel/commit/04670543f1cf2ab7b5317030ea6f7d5e587c75d8) | Bind in_aton native harness and C metadata to the checked-shift source revision |
| 83 | [e1fd2230](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e1fd2230b2991158440abf503f570e5500ec84fd) | Publish complete native IPv4 parsing qualification and retained original observations |
| 84 | [3692b088](https://github.com/TrillionniumFoundation/HeptaKernel/commit/3692b088c7411d82bc1458a8b058ed7660e66503) | Add bounded Linux glob_match HIA source and 758-case source qualification |
| 85 | [ed7d1a9f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19) | Publish fixed original-C glob_match reference sources and source review |
| 86 | [f356f306](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f356f30633903ed7f98bbd7e66474065be6e7513) | Implement five fixed Linux UCS-2 helpers in HIA with source qualification |
| 87 | [152f187d](https://github.com/TrillionniumFoundation/HeptaKernel/commit/152f187d2ad45dca87ad1327ae0f2d735d63d7f8) | Implement UCS-2 comparison with readonly sharing and 1,978-call source qualification |
| 88 | [c35d9920](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c35d9920fbe4c76565c7806172b5b7860e1bb8ce) | Publish complete in_aton R2 evidence, original process history and independent full-archive review |

The [machine-readable record](../validation/hia-rewrite-progress-20261228-b6de.json) binds the source inventory, batch commits and scope of each result. Later completed batches require a new update. Evidence publication commits preserve their original call counts and add no new native execution.

Concurrent main commits for hex validation, QEMU dependencies, case folding and bitmap primitives were preserved when publishing these batches. Their execution results are not counted as runs performed by this workstream.
