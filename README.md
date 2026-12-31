# HeptaKernel

HeptaKernel is a HIA implementation project targeting the complete Linux kernel
interface and platform scope at the pinned Linux 7.3.4 baseline. The repository
started empty on 2026-11-15.

The integrated implementation executes native HIA memory discovery, physical
allocation, privileged register changes, bounded file operations and e1000 DMA
in freestanding x86-64 QEMU guests. Its two-task PIT fixture switches real CPL3
address spaces; user programs issue actual read/write and positional-I/O
syscalls. Independent host oracles check descriptor operations and IPv4/IPv6
protocol components. Full Linux compatibility and a completely HIA kernel
remain unfinished.

## HIA rewrite progress and remaining blockers

The [retained implementation and evidence record](docs/hia-rewrite-progress-20261228-b6de.md) lists exact commits, runtime graph identities, completed native and guest campaigns, and the remaining whole-Linux acceptance boundaries. The [machine-readable summary](validation/hia-rewrite-progress-20261228-b6de.json) keeps component qualification and default-runtime adoption separate.

## Current execution frontier — 2026-12-31

The [native HIA calendar conversion qualification](validation/native-linux-timeconv-v1-20261231/native-profile-r2/README.md)
now retains 10,957 actual HIA calls against 10,870 original Linux C calls,
12 compiled modules, protected-buffer and retained-owner checks, and a complete
saved replay. Its explicit Make entry points passed 11 rendering/error checks.
The original failed linker-profile attempt remains preserved alongside the
successful revision. Default-runtime integration remains a separate task.

The default `make` target selects the 105-object [production entry](docs/production-kernel-entry-v3.md).
The [restored runtime105 qualification and default adoption](docs/runtime105-restored-default-adoption-v1.md)
retain the original build and both ELF images, a complete 24-case execution,
and its independent saved semantic aggregation. The execution records 696
syscall entries and 696 returns, with sixteen successful initial user entries
and eight expected early refusals. The current default entry binds those same
images to the current Makefile through the original recursive build verifier.

The 104-object and 102-object entries remain available through
`make production-kernel-v2` and `make production-kernel`. The
[cold-memory pipeline](docs/hia-cold-memory-runtime-pipeline-v1.md) retains the
original runtime103 and runtime104 matrices and their saved aggregations.
Build-entry adoption creates a current source receipt; its execution count is
zero. The separately retained runtime105 campaign supplies the guest evidence.

Completed component batches retain their complete original build and execution
evidence, saved semantic replay, and archive byte/mode readback:

| Component | Actual retained validation | Evidence |
| --- | --- | --- |
| [Typed descriptor status flags](docs/native-ext2-typed-status-flags-v1.md) | Nine HIA objects; 661 owner calls, including 162 calls across three retained flows; 140 separately recorded raw Linux comparisons. All 13 exports pass the existing stack limit, maximum 65,152 / 65,536 bytes. Shared resident OFDs carry `O_APPEND`; immutable ext2 status changes retain their declared refusal. | [Complete batch](validation/native-ext2-typed-status-flags-v1-20261230/README.md) |
| [Six UCS-2 exports](docs/native-linux-ucs2-v1-native-qualification.md) | 5,402 HIA calls, 5,108 original C calls, 237 HIA readonly-alias calls and 34 protected calls. Six compiled incorrect modules are detected; all export stack proofs pass, maximum 21,280 bytes. | [Complete batch](validation/native-linux-ucs2-v1-20261230/README.md) |
| [Bounded glob matching](docs/native-linux-glob-v1-native-qualification.md) | 2,280 HIA and bounded C-wrapper calls; 2,135 actual original glob entries and 145 bounded refusals. Includes 61 protected calls, 16 retained calls and three compiled incorrect variants; maximum stack 25,168 bytes. | [Complete batch](validation/native-linux-glob-v1-20261230/README.md) |
| [Generic scalar bcmp](docs/native-linux-bcmp-v1.md) | 66,881 HIA calls and 66,264 original C calls, covering all 65,536 unsigned byte pairs, 467 HIA readonly-alias calls, ten retained calls and 111 protected calls. Four compiled incorrect variants are detected; maximum stack 10,192 bytes. | [Complete batch](validation/native-linux-bcmp-v1-20261230/README.md) |
| [NR64/NR65 cpumask next-wrap](docs/native-linux-cpumask-next-wrap-v1.md) | 2,546 native HIA calls and 2,169 original-C calls retain signed-int cursor conversion, original-offset fallback and the physical 8/16-byte C arrays. Eight retained streams preserve each side's own actual preceding result; 40 protected HIA calls include ten null-pointer pre-load refusals, with 22 defined-domain protected C calls. Five compiled incorrect modules are detected. Both correct exports require 10,336 / 65,536 stack bytes; 44 saved-evidence corruption controls pass. | [Complete batch](validation/native-linux-cpumask-next-wrap-v1-20261230/README.md) |
| [LE64 bitmap word access](docs/native-linux-bitmap-word-access-v1.md) | 19,026 HIA calls and 18,301 original C calls, including 13,330 actual void returns; 12 retained calls, 224 allocated protected calls and 137 raw no-access calls. Five compiled incorrect variants are detected; all 24 export stack proofs pass, maximum 12,784 bytes. | [Complete batch](validation/native-linux-bitmap-word-access-v1-20261230/README.md) |
| [Bounded bitmap parser](docs/native-linux-bitmap-parse-v1.md) | 6,782 HIA calls and 5,765 original C calls, including 1,392 C errors with actual partial writes; 103 allocated protected cases, 500 raw no-access cases and ten retained calls. Six compiled incorrect variants are detected; all seven export stacks are 24,496 bytes. | [Complete batch](validation/native-linux-bitmap-parse-v1-20261230/README.md) |
| [LE64 bitmap weight from an offset](docs/native-linux-bitmap-weight-from-v1.md) | 25,612 HIA calls and 24,991 original C calls, including 12,891 empty-interval returns; 84 allocated protected cases, 248 raw no-access cases and ten retained calls. Six compiled incorrect variants are detected; maximum stack 8,992 bytes. | [Complete batch](validation/native-linux-bitmap-weight-from-v1-20261230/README.md) |
| [Weighted bitmap OR/XOR](docs/native-linux-bitmap-weighted-binary-v1.md) | 134,375 HIA calls and 132,655 original C calls, including both full byte-pair domains and 1,078 / 426 actual HIA / C source aliases; 276 protected calls and ten retained calls. Five compiled incorrect variants are detected; maximum stack 13,360 bytes. | [Complete batch](validation/native-linux-bitmap-weighted-binary-v1-20261230/README.md) |
| [Bitmap copy, tail clearing and extension](docs/native-linux-bitmap-copy-tail-v1.md) | 9,475 HIA calls and 6,670 original void C calls; 115 allocated protected cases, 1,360 raw cases and ten retained calls with three caller byte updates. Same-word count greater than size and zero-count extension retain their original behavior. Six compiled incorrect variants are detected; maximum stack 18,832 bytes. | [Complete batch](validation/native-linux-bitmap-copy-tail-v1-20261230/README.md) |
| [Bitmap list parsing](docs/native-linux-bitmap-parselist-v1.md) | 3,280 HIA calls and 2,730 original signed-int C calls, including 2,089 error returns and 259 errors preserving a prior committed region; 154 allocated protected cases, 158 raw cases and ten retained calls with 46 caller byte updates. Seven compiled incorrect variants are detected; maximum stack 30,784 bytes. | [Complete batch](validation/native-linux-bitmap-parselist-v1-20261230/README.md) |
| [Bitmap region allocation and release](docs/native-linux-bitmap-region-v1.md) | 6,306 HIA calls and 4,368 original C calls, including 1,394 actual void returns, 110 raw no-access finds, ten exact scanned-prefix C cases and 1,393 unaligned specified-position C calls; 12 retained calls preserve continuous ownership. Seven compiled incorrect variants are detected; all 24 export stack proofs pass, maximum 21,040 bytes. | [Complete batch](validation/native-linux-bitmap-region-v1-20261230/README.md) |
| [Captured bitmap remapping](docs/native-linux-bitmap-remap-v1.md) | 9,080 HIA calls and 6,122 original void C calls; 78 allocated protected cases, 2,486 raw cases and twelve retained calls with eleven transitions and seven caller assignments. The six-word public ABI retains readonly aliases. Seven compiled incorrect variants are detected; correct stack 62,752 bytes, maximum 62,944 / 65,536 bytes. | [Complete batch](validation/native-linux-bitmap-remap-v1-20261230/README.md) |
| [Dynamic bitmap zero, fill and copy](docs/native-linux-bitmap-bulk-dynamic-v2.md) | 5,508 HIA calls and 4,274 original void C calls, including six actual 1 MiB operations per side; full u32 count arithmetic retains the original alignment wrap. The previous 4 KiB capture and 32,768-bit policy caps are removed. Twelve retained calls preserve eleven transitions and five caller assignments. Eight compiled incorrect variants are detected; all 27 export stack proofs pass, maximum 8,608 bytes. | [Complete batch](validation/native-linux-bitmap-bulk-dynamic-v2-20261230/README.md) |
| [Dynamic bitmap AND, OR, XOR and ANDNOT](docs/native-linux-bitmap-binary-dynamic-v2.md) | 13,046 HIA calls and 5,516 original C calls, including 2,757 actual bool returns and 2,759 void returns. Eight actual 1 MiB operations per side, full u32 counts and u64 source offsets pass; AND/ANDNOT clear final-word padding while OR/XOR retain it. Readonly exact and partial aliases and fourteen retained calls preserve their recorded state. Eight compiled incorrect variants are detected; all 36 export stack proofs pass, maximum 14,032 bytes. | [Complete batch](validation/native-linux-bitmap-binary-dynamic-v2-20261230/README.md) |
| [Dynamic bitmap relations](docs/native-linux-bitmap-relations-dynamic-v1.md) | 7,711 HIA calls and 4,297 original C bool calls, including 2,297 true and 2,000 false returns. Equal, intersects, subset and OR-equal use one readonly pool with full u32 counts and full u64 offsets. Eight actual 1 MiB operations per side and fourteen retained calls pass. Exact readonly aliases occur 287 HIA / 247 C times and partial aliases 180 / 26 times. Eight compiled incorrect variants are detected; all 36 export stack proofs pass, maximum 12,928 bytes. | [Complete batch](validation/native-linux-bitmap-relations-dynamic-v1-20261230/README.md) |
| [Dynamic bitmap complement](docs/native-linux-bitmap-complement-dynamic-v2.md) | 7,367 HIA calls and 6,174 original void C calls preserve full-word inversion, including the final padding bits. Distinct buffers and one-owner in-place calls use full u32 counts and complete extent admission. Four actual 1 MiB operations per side and fourteen retained calls pass. All 41 protected C calls place every active required end at its guard boundary. Eight compiled incorrect variants are detected; all 18 export stack proofs pass, maximum 8,752 bytes. | [Complete batch](validation/native-linux-bitmap-complement-dynamic-v2-20261230/README.md) |
| [Original-C reciprocal scale](docs/native-linux-reciprocal-scale-v2.md) | 8,105 HIA calls and 8,105 actual unsigned-int32 C calls preserve the existing 527-byte HIA implementation and all 8,097 labeled raw-u64 pairs. Eight compiled incorrect variants are detected, including the full 8,589,934,588 wrong shift31 result. All nine export stack proofs pass, maximum 6,736 bytes; forty saved-observation controls and eighteen audited static decodes pass. | [Complete batch](validation/native-linux-reciprocal-scale-v2-20261230/README.md) |
| [Original-C integer square roots](docs/native-linux-int-sqrt-v2.md) | 15,370 HIA calls and 15,370 actual original C calls retain all 15,362 labeled raw-u64 inputs across the two exports. LP64 unsigned-long64 and original u32 C results are observed separately. Eight compiled incorrect variants are detected, including a complete 4,294,967,296 HIA result. All eighteen export stack proofs pass, maximum 7,792 bytes; fifty-five saved-observation controls and eighteen audited static decodes pass. | [Complete batch](validation/native-linux-int-sqrt-v2-20261230/README.md) |
| [Original-C software population count](docs/native-linux-hweight-v2.md) | 79,725 HIA calls and 79,725 actual original C calls preserve all 79,700 labeled raw-u64 inputs and the complete selected 8/16-bit domains. Four exact C interfaces retain unused upper argument bits and full HIA returns. Twenty-five compiled incorrect variants are detected, including 4,294,967,296. All 104 export stack proofs pass, maximum 7,744 bytes; ninety-six saved-observation controls and fifty-two audited static decodes pass. | [Complete batch](validation/native-linux-hweight-v2-20261230/README.md) |
| [Original-C greatest common divisor](docs/native-linux-gcd-v2.md) | 14,913 HIA calls and 14,913 actual LP64 original C calls preserve all 14,880 labeled raw-u64 pairs and 166 repeated stimuli. Thirty-three compiled incorrect subjects are detected, including the full 4,294,967,296 HIA return. All 68 export stack proofs pass, maximum 10,000 bytes; 113 saved-observation controls and 68 audited static decodes pass. The initial compiler rejection and exact fixture adaptation remain in the evidence. | [Complete batch](validation/native-linux-gcd-v2-20261230/README.md) |
| [Original-C least common multiple](docs/native-linux-lcm-v2.md) | 29,803 HIA calls and 29,803 actual LP64 original C calls preserve all 29,760 labeled raw-u64 pairs and 332 repeated stimuli. Four exact C interfaces retain complete 64-bit results; the numeric32 HIA profiles compare their defined low-word projections, with 5,554 correct full-C differences retained. Forty-three compiled incorrect subjects are detected. All 176 export stack proofs pass, maximum 15,232 bytes; 88 audited replay decodes pass. | [Complete batch](validation/native-linux-lcm-v2-20261230/README.md) |
| [LP64 rational approximation](docs/native-linux-rational-v1.md) | The retained December 28 campaign has 7,049 correct HIA calls and three separately compiled incorrect subjects, for 7,052 total HIA calls. Original-C wrapper and getter calls are each 7,052; 6,858 entries reach the unchanged original algorithm. Two saved replays each check all four builds with zero new target calls. The entry-inclusive peak is 6,192 bytes, requiring 22,672 / 65,536 bytes under the unchanged stack policy. | [Complete batch](validation/native-linux-rational-v1-20261228/README.md) |
| [CRC8 byte tables and checksums](docs/native-linux-crc8-v1-qualification.md) | 5,414 native HIA calls and 5,152 original C calls preserve complete byte owners, real void/unsigned-char returns, readonly table/data aliases, full-width metadata and independent retained checksum carries. All nine incorrect native subjects are detected; 30 export stack proofs pass, maximum 9,904 bytes. Audited saved replay passes. | [Complete batch](validation/native-linux-crc8-v1-20261230/README.md) |
| [CRC16 readonly checksums](docs/native-linux-crc16-v1-qualification.md) | 4,915 native HIA calls and 4,534 original C calls preserve one readonly byte owner, real unsigned-short returns, full-width metadata and separately carried actual checksum results. All nine incorrect native subjects are detected; 10 export stack proofs pass, maximum 8,896 bytes. Audited saved replay passes. | [Complete batch](validation/native-linux-crc16-v1-20261230/README.md) |

The call totals include the explicitly labeled incorrect-variant calls. Saved
replay adds no target calls, library loads, HIA compilation or guests; its
permitted original static decoders are recorded separately. These batches
qualify their stated component contracts. Default-runtime integration and the
whole-Linux acceptance ledger retain their separate requirements. Hosted CI
results are established by the corresponding completed run, not by workflow
publication.

The [native bitmap Make entry points](docs/native-linux-bitmap-make-v2.md) expose
the complete word-access, hexadecimal/list parser, weight, copy-tail, region and remap campaigns. Their [entry and worker
recovery evidence](validation/native-linux-bitmap-make-v2-20261230/README.md)
includes actual saved replay after restoring the published original files.
The [copy-tail entry check](validation/native-linux-bitmap-copy-tail-entry-v1-20261230/README.md)
also retains an actual root-Make replay of its complete original campaign.
The [list-parser entry check](validation/native-linux-bitmap-parselist-entry-v1-20261230/README.md)
retains its separate actual root-Make replay and complete dependency bindings.
The [region entry check](validation/native-linux-bitmap-region-entry-v1-20261230/README.md)
retains the corresponding complete root-Make replay for all three region operations.
The [remap entry check](validation/native-linux-bitmap-remap-entry-v1-20261230/README.md)
retains the complete root-Make replay of the revised six-word ABI campaign.
The [dynamic binary entry check](validation/native-linux-bitmap-binary-dynamic-entry-v2-20261230/README.md)
retains the root-Make replay of the full-count AND, OR, XOR and ANDNOT campaign.
The [dynamic relations entry check](validation/native-linux-bitmap-relations-dynamic-entry-v1-20261230/README.md)
retains the complete root-Make replay of all four readonly relation operations.
The [dynamic complement entry check](validation/native-linux-bitmap-complement-dynamic-entry-v2-20261230/README.md)
retains the complete root-Make replay of distinct-buffer and in-place complement.

The [original-C scalar Make entries](docs/native-linux-scalar-make-v2.md) expose
the complete reciprocal-scale, integer-square-root, software-population-count, greatest-common-divisor and least-common-multiple campaigns and their audited saved replays. Their
[entry evidence](validation/native-linux-reciprocal-scale-entry-v2-20261230/README.md)
retains root and fragment routes with paths containing spaces. The
[integer-square-root entry evidence](validation/native-linux-int-sqrt-entry-v2-20261230/README.md)
retains the corresponding complete saved replay for both scalar domains.
The [software-population-count entry evidence](validation/native-linux-hweight-entry-v2-20261230/README.md)
retains all four scalar exports and their exact original-C call boundaries.
The [greatest-common-divisor entry evidence](validation/native-linux-gcd-entry-v2-20261230/README.md)
retains both paired scalar profiles and their complete audited saved replay.
The [least-common-multiple entry evidence](validation/native-linux-lcm-entry-v2-20261230/README.md)
retains all four paired profiles and their full original-C results.

The scalar fragment also provides `qualify-linux-rational-v1`,
`replay-linux-rational-v1`, and `verify-linux-rational-archive-v1`.
The first uses the published author, native acquisition and saved-replay drivers
with a fresh `HIA_SCALAR_NATIVE_WORK/rational-v1` directory; it is also part of
`qualify-linux-scalar-v2`. The replay target requires
`HIA_SCALAR_REPLAY_REPORT` and the report's exact source, tool and output paths;
`HIA_SCALAR_REPLAY_WORK/rational-v1` must be fresh. The December 28 replay
remains bound to its frozen old author. Its repaired published author generates
identical HIA and ABI bytes, but is a different source identity, so the old
report is not replayed against this current checkout.
`make verify-linux-rational-archive-v1` instead reads the complete published
archive without extraction, compilation, static decoding, library loading or
target calls. `HIA_RATIONAL_ARCHIVE` may relocate those same bytes; the fixed
SHA-256 is mandatory. The public entry does not qualify kernel clock callers,
output-pointer aliasing, native 32-bit unsigned-long behavior, guests or default
runtime adoption.

The [public rational entry verification](validation/native-linux-rational-entry-v1-20261230/README.md)
retains the complete first ten-process Make dry-route review.

The [CRC Make entry](docs/native-linux-crc-make-v1.md) exposes the complete
`qualify-linux-crc8-v1` and `qualify-linux-crc16-v1` campaigns, plus
`replay-linux-crc8-v1` and `replay-linux-crc16-v1` for saved observations.
The [CRC8](validation/native-linux-crc8-entry-v1-20261230/README.md) and
[CRC16](validation/native-linux-crc16-entry-v1-20261230/README.md) entry evidence records root/fragment routes
and actual saved replay of each original campaign.

## Retained execution frontier — 2026-12-28

The [bitmap word-fill integration](docs/native-linux-bitmap-bulk-word-fill-v1.md) connects all four bounded 32/64-bit zero/fill entries to the actual native HIA word-fill provider in a two-object graph. All 3,006 original cases run at eight alignments: 24,048 candidate calls and 24,048 frozen-owner calls, with 9,616 pinned Linux C comparisons. Both HIA graphs pass 522 protected/shape calls; four compiled incorrect graphs and 27 saved-replay tests pass. The complete linked call graph requires at most 13,936 / 65,536 stack bytes.

The [native truncating concatenation](docs/native-linux-strlcat-v1.md) adds HIA `strlcat`, preserving the complete requested-length return and final NUL under truncation. It passes 4,342 native calls, 2,440 exact Linux C comparisons, 146 protected-memory/shape calls, four compiled incorrect implementations and 17 strict saved-data replay tests. Maximum stack is 10,624 / 65,536 bytes; full roots and original execution artifacts are retained.

The [native typed word fills](docs/native-linux-memset-words-v1.md) add HIA `memset16`, `memset32` and `memset64` with full-width element counts and complete pre-store bounds checks. The retained campaign passes 6,459 ordinary calls, 4,369 exact Linux C comparisons, 503 protected-memory/shape calls and four compiled incorrect implementations. Complete native/oracle replay and 13 changed-evidence controls pass; an independent peer adds 1,566 separate native calls. Maximum stack is 10,144 / 65,536 bytes. Default caller adoption remains separate.

The [native string copy and concatenation](docs/native-linux-string-copy-v1.md) adds HIA `strcpy`, `stpcpy`, `strcat` and `strncat`. Its retained recovery campaign passes 16,083 ordinary calls, 8,569 exact pinned Linux C comparisons, 882 protected-memory/shape calls and four compiled incorrect implementations. Complete saved replay and 20 changed-evidence controls pass; maximum stack is 13,840 / 65,536 bytes. The complete compiler, source and observation capsule is retained. Default caller adoption remains separate.

The [327-page dual-root workspace lease](docs/native-directory-workspace327-lease-guest-v1.md) now passes actual PC and Q35 execution of the original sixteen-object HIA graph. The selected guests perform 100 top-level HIA calls, including 58 lease operations and 32 hardware page faults. Independent physical replay checks both complete table images, all 327 workspace pages and twelve allocated task frames per machine. The complete caller requires 64,336 / 65,536 stack bytes. Two recompiled incorrect Kernel implementations are detected on both machines, and ten corrupted physical captures are rejected. This closes the isolated privileged-execution gap; default-runtime adoption remains a separate integration step.

The [resident stat/lstat string-provider caller](docs/native-vfs-path-stat-root-string-v1.md) now invokes the qualified HIA `strnchr` through a complete two-object graph. Its 28,449 production calls and 146 protected-memory calls match an independently compiled original owner and the independent root-stat model. All 28 owner functions are retained; the changed pathname scan preserves error precedence and page boundaries. The complete old and new stack bounds are both 33,376 / 65,536 bytes. Four compiled incorrect callers and eight saved-replay tests pass.

The [native substring search](docs/native-linux-substring-v1.md) adds `strstr` and `strnstr` with 39,338 ordinary HIA calls, 23,599 pinned Linux C comparisons and 653 separate protected-memory calls. The implementation preserves the original length-limited search across embedded NULs, full-width counts and bounded-view refusal. Four compiled incorrect implementations and seventeen saved-replay tests pass; the maximum stack requirement is 15,568 / 65,536 bytes. Native CI runs the complete component qualification.

The [native byte search, length and character-set spans](docs/native-linux-string-span-v1.md) add six HIA exports: `memchr`, `strlen`, `strnchr`, `strspn`, `strcspn` and `strpbrk`. The selected campaign passes 17,067 ordinary calls (including 297 aliased-view calls), 15,125 pinned Linux C comparisons and 830 separate protected-memory calls. Four compiled incorrect implementations are detected; complete saved replay and twelve replay tests pass. All exports retain the 65,536-byte stack policy with a 12,256-byte maximum. Make and native CI run the complete component campaign.

The [native string comparison and search](docs/native-linux-string-search-v2.md) and [bounded string copying](docs/native-linux-strscpy-v1.md) now add seven HIA exports: `strcmp`, `strncmp`, `strchr`, `strchrnul`, `strrchr`, `strscpy` and `strscpy_pad`. The selected campaigns execute 144,570 and 7,304 ordinary HIA calls, plus 845 and 220 protected-memory calls. Exact pinned Linux C oracles, complete backing-memory observations, unchanged native stack checks, 26 saved-evidence controls and eight compiled incorrect implementations qualify the two components. Shared Make and native CI entry points run both campaigns. These component results retain separate default-runtime adoption requirements.

The [typed ext2 descriptor lifecycle](docs/native-ext2-typed-fd-lifecycle-v1.md) now executes `close_range` while preserving shared OFD references and resident/directory/regular bindings: 2,588 primary and 519 independent native HIA calls pass. Complete saved replay rechecks all 2,588 primary observations. Its eight-object graph passes all twelve export stack checks with a 65,056-byte maximum under the original 65,536-byte policy. The [original source and observations](validation/native-ext2-typed-fd-lifecycle-v1-20261228/README.md) retain the earlier one-call harness failure separately. Shared Make/CI entry points now run flags and lifecycle as separate complete campaigns. Default integration and full Linux acceptance remain open.

The [typed ext2 descriptor flags](docs/native-ext2-typed-fd-flags-v1.md) now pass 509 primary and 432 independent native HIA calls, with complete saved replay of all 941 observations. Their complete seven-object graph passes all eleven export stack checks at the unchanged 65,536-byte budget; the maximum requirement is 65,152 bytes. The [source and raw observations](validation/native-ext2-typed-fd-flags-v1-20261228/README.md) are retained. This increment qualifies exclusive ordinary host calls; default integration and full Linux acceptance remain open.

The [default production entry](docs/production-kernel-entry-v1.md) now builds
and verifies a 102-object HIA kernel through bare `make`. Its additional HIA
configuration owner initializes the anonymous-memory header from admitted
cold state. The complete 24-case production campaign passes 696 syscall
entries and returns; independent saved replay and 44 final-image mutation
controls pass. A fresh five-stage default build produces the exact same two
kernel images. Its cached verification leaves all 26,533 retained files
unchanged, and the merged Makefile successfully adopts that composition.
[Complete entry evidence](validation/production-kernel-entry-v1-20261228/README.md)
retains the distinct build, cache and adoption identities. This production
suite is separate from the retained 83-target workflow described below.

The [V7 callback observation producer](docs/native-default-task-callback-producer-tls-v7.md)
now constructs the existing captured-route receipt and directly composes its
unchanged V6 completion owner. Its five-object native graph passes 3,868
production calls, including 36 inaccessible-pointer shape checks, and detects
three separately compiled incorrect implementations. Both original stack
budgets pass; the largest requirement is 61,552 of 65,536 bytes. The
[complete retained capsule](validation/native-default-task-callback-producer-tls-v7-20261228/README.md)
contains all 467 files from the final and separately attributed earlier
attempts. Independent saved replay passes. The next integration connects this
ordinary producer to actual privileged TLS and complete User-view/NONBLOCK
executions under the captured task's physical lifetime.

The [cold-to-anonymous bitmap lifecycle](docs/native-disk-init-bitmap-anon-guest-v1.md)
now links 18 real HIA objects and passes eight PC/Q35 guests at 8, 16, 32 and
64 MiB. Six guests complete cold discovery, handoff, anonymous initialization,
mapping, protection changes, middle-page retirement, zeroed reuse and final
retirement. Both 8 MiB guests refuse with `-ENOMEM` while retaining phase zero.
Independent replay checks 64 native entry records, 192 complete page records
and 178 changed semantic traces. The full execution and build archives retain
their original identities; the reproducible Make/CI entry builds the identical
machine image. These are single-BSP CPL0 fixture results.

The new [HIA anonymous configuration owner](docs/native-disk-init-bitmap-anon-config-v1.md)
also passes 990 guarded production calls and seven compiled incorrect
implementations. It admits the cold receipt and physical layout before writing
the coordinator header, preserving the live allocator and all state on refusal.
Its complete ordinary-native archive is published separately; integration of
this additional owner into the guest receives its own execution record.

### Retained runtime and component campaigns

The [native queue batch](docs/native-linux-queues-progress-20261227.md) adds
13 HIA list/hlist operations with 49,331 selected ordinary native calls,
193 protected-memory calls and 17 detected compiled incorrect implementations.
Its component evidence and pending FD/PMM integration are recorded separately
from the runtime workflow counts below.

The retained fault-controls runtime102 workflow has complete published evidence for
**68 of its 83 targets**: **67 candidate-bound targets and one independent
reference-model target**. The candidate-bound total comprises 26 guest targets,
17 fresh native targets, eight retained native qualifications, 15 static
binding targets and one separately booted arena-owner fixture target. Fifteen
workflow targets remain outside this complete published snapshot.
These counts describe this specific workflow, not full Linux completion.

The nine runtime102 image campaigns retain their original 152 PC/Q35 boots,
4,506 syscalls, 4,496 returns and ten terminal calls: 144 original-image boots
plus eight explicit caller variants retaining all 102 native objects. The four
new arena fixture boots, 98 actual candidate-owner calls and 98 separate legacy
control calls retain distinct attribution. New layout/initial-stack evidence
adds 91 original native calls and an independent complete 85-case payload
replay. Entry-stack, startup and resource-layout controls reject 97, 370 and
21 altered inputs respectively. PMM and user-memory claim add 889 actual
native calls with complete saved-catalog/lifetime replay.

The published [user paging/context](docs/disk-init-fault-controls-user-boot.md)
archive retains 4,866 calls; the [cold boot memory](docs/disk-init-fault-controls-boot-memory.md)
archive retains 105 calls plus a separate prelink gate. All 743 and 787 archive
members, exact execution sources, original reports and fresh replay logs have
been checked locally, bringing three targets into the complete snapshot.
Two further [exec acquisition targets](validation/runtime102-exec-acquire-20261227/SOURCE_PUBLICATION.md)
have passed execution and two independent 527-record replays. Their complete
archive is verified on the execution host; local transfer remains pending,
so they remain outside the complete-evidence total.

The separate v8 terminal-lifecycle fixture now runs a second native task
lifetime on reclaimed stacks. Six PC/Q35 guests observe 64 real APIC IRQs,
including 16 in the new lifetime; positive runs reclaim and scrub eight pages
twice, ending at allocator generation three. The old tombstone/epoch remains
retired while the new lifetime uses a separate registration. This fixed BSP
CPL0 fixture retains its own qualification.

A new HIA callback-completion owner has passed 274 native calls and 385
separate original-provider reference calls. Its linked runtime103 image now
passes four actual PC/Q35 boots with 204 completion calls, 202 user returns
and two terminal publications, followed by independent saved replay and
55 image/report/trace refusals. The [source publication and measured result](validation/callback-complete-v1-runtime-20261227/SOURCE_PUBLICATION.md)
record the complete raw archive's transfer status. The separate
[complete baseline34 campaign](docs/native-disk-init-callback-complete-v1-baseline34.md)
now passes 34 actual boots, 1,074 system calls and 1,068 completed returns.
An independent qualification runs the frozen original reader, enforces exact
scope booleans and the QEMU launcher/binary pair, rejects ten altered inputs,
and passes a second process readback. Its sources, complete qualification
report and process receipts are published; its large raw guest archive remains
on the execution host. Qualification readbacks add no guest execution credit.

The additive runtime104 image now executes HIA user-access deactivation after
real process exit. Four production guests retain 204 completion calls, 202
ordinary returns and two terminal deactivations; two separate privileged
fixtures observe 22 calls, including 20 admission refusals. Both fresh saved
replays pass. The [frozen sources and execution receipt](validation/native-disk-init-exit-deactivate-v1-20261227/README.md)
retain the exact r7 inputs while the complete raw dependency archive is being
prepared. This campaign releases no physical pages or claims and includes no
post-deactivation CPL3 access probe. These separate103/104 campaigns contribute
no credit to the runtime102 matrix above.

See the [current progress and remaining work](docs/full-hia-rewrite-progress-20261227-a51f.md)
and [exact 83-target evidence snapshot](validation/runtime102-frontier-20261227-a51f/snapshot-v4.json).
All seventeen whole-system gates, 422 syscall rows and 659 source-family
obligations retain their existing full-scope pending states. Full Linux
acceptance remains **HOLD**. Historical checkpoints below keep their original
source and execution attribution.

## Checkpoint 255 — HIA fault-control capture source candidate

Added a three-scalar HIA control-register capture helper and a separate complete caller candidate from the default fatal-trap path. Full-width CR4/CR0/CR3/CR2 sampling, eight ordered dword stores, original176-byte frame transport and exact-zero publication are preserved; nonzero returns restore32 bytes before the original fatal path. The complete one-span inverse preserves all remaining assembly.

Root matched the entire author10388, independent25580 and source-stack197 results. The457 finite inputs comprise332 accepts and125 refusals. Conditional stack peaks are2128/2432/3984 bytes; the existing3x+4096 policy uses16048 of16384 bytes. These are source/data results: native alias, new objects, new prefix and two loaded-image/machine-stack qualification remain pending. Default BOOT/build/CI is unchanged; full_rewrite_complete remains false.

See [checkpoint review](validation/disk-init-fault-controls-v1/checkpoint-255/REPLAY.md), [candidate contract](compatibility/disk-init-fault-controls-source-candidate-v1.json), and [source explanation](docs/DISK_INIT_FAULT_CONTROLS_SOURCE_CANDIDATE_V1.md).

## Checkpoint 254 — Replace actual frame-check assembly with HIA call

The isolated callback now passes the real frame and task labels to HIA f27 and accepts only return1. It removes the original comparison span, reducing the callback from 221 to 140 assembly instructions while preserving the complete f26/guard/EOI/RET suffix and BSS. Root reproduced full author and independent results over 209 conditional caller inputs. The HIA calls remain separate within the four-frame maximum. Runtime, physical-lifetime and default-adoption qualification remain open.

Evidence: [caller migration](docs/X86_OWNER_CURRENT_FRAME_CALLER_V1.md), [root review](validation/x86-owner-current-frame-caller-v1/checkpoint-254/root-result.json), [complete artifact map](validation/x86-owner-current-frame-caller-v1/checkpoint-254/row-map.json).

## Checkpoint 253 — Current-frame checks implemented in HIA

Added f27 for the actual current-frame data predicate, preserving the repaired parent and all 27 functions. It checks complete geometry before observing the saved RIP/RSP, CS/SS, IF bit and 15 GPRs. Root reproduced the full author and independent results over 438 complete inputs. The independent review retains writable-RMW effects and a sequential-snapshot counterexample. The source fits the unchanged structural limits; caller wiring, physical execution and default adoption remain separate.

Evidence: [HIA predicate](docs/X86_NATIVE_OWNER_CURRENT_FRAME_V1.md), [root review](validation/x86-native-owner-current-frame-v1/checkpoint-253/root-result.json), [complete artifact map](validation/x86-native-owner-current-frame-v1/checkpoint-253/row-map.json).

## Checkpoint 252 — Remove the complete-unit basic-block exception

Repaired legacy f2's 66-assignment block with an exact straight-line split into 12 and 54 assignments. The 12 typed bindings preserve all 55 cross-block uses; all 26 other functions and every preexisting effect remain unchanged. Root reproduced the full independent 14,496-check result. Every block and parameter list now fits the unchanged structural limits; actual compiler and execution qualification remain open.

Evidence: [source repair](docs/X86_OWNER_BLOCK_SPLIT_V1.md), [root review](validation/x86-owner-block-split-v1/checkpoint-252/root-result.json), [complete artifact map](validation/x86-owner-block-split-v1/checkpoint-252/row-map.json).

## Checkpoint 251 — Actual caller uses HIA frame-or-zero return

Connected the isolated deferred caller to HIA f26 and removed its separate owner selection, cell dereference and mutation calls. The raw frame-or-zero result is retained without inventing an internal status; every zero permanently quarantines before EOI. Root reproduced the complete1,747-check author and4,769-check independent results. The65 frozen compositions include11 returns and54 quarantines, with all6 published-before-zero cases isolated. BSS remains66,280 bytes. Native execution, physical lifetime, final release and default adoption remain open.

Evidence: [caller contract](docs/X86_OWNER_SELECTED_CALLER_V1.md), [root review](validation/x86-owner-selected-caller-v1/checkpoint-251/root-result.json), [complete artifact map](validation/x86-owner-selected-caller-v1/checkpoint-251/row-map.json).

## Checkpoint 250 — HIA selected frame and cooperating mutation

Added HIA f26, preserving all 26 predecessor functions. The new entry validates and reads the selected cell, performs the cooperating transfer, and returns the originally captured physical frame or zero. Root reproduced the complete 8,001-check author and 21,427-check independent results over 380 inputs. Six inputs publish owner state before returning zero, so zero requires permanent quarantine. Equal-value CMPXCHG operations retain their write effects. The source remains unexecuted; whole-unit block admissibility, physical lifetime, terminal completion and default adoption are separate obligations.

Evidence: [HIA contract](docs/X86_OWNER_SELECTED_MUTATION_V1.md), [root review](validation/x86-owner-selected-mutation-v1/checkpoint-250/root-result.json), [complete artifact map](validation/x86-owner-selected-mutation-v1/checkpoint-250/row-map.json).

## Checkpoint 249 — Deferred IRQ observer and exact restore geometry

Added a source-level deferred observer to the registered caller. Later PENDING callbacks validate the current IRQ frame and retained held3 lease before another handoff. The complete parent inverse preserves the 66,280-byte BSS. Root reproduced the corrected 800-check author result and the independent 1,175-check result in full. The review fixes 16 odd-POP alignment addresses while preserving the assembly source and all other result fields. Every nonzero f25 outcome permanently quarantines; real IRQ/IRET qualification, safe final release, stack reclamation and default integration remain open.

Evidence: [source contract](docs/X86_OWNER_LEASE_DEFERRED_OBSERVER_V1.md), [root review](validation/x86-owner-lease-deferred-observer-v1/checkpoint-249/root-result.json), [complete artifact map](validation/x86-owner-lease-deferred-observer-v1/checkpoint-249/row-map.json).

## Checkpoint 248 — Actual caller registration and single handoff

An isolated copy of the real boot/IRQ caller now binds HIA registration, exact initial lease and cooperating mutation to concrete BSS and stack symbols. It retains the held token across callback return and quarantines later transactions while terminal lifetime remains open.

Root matched complete author and independent static results. The EOI model defect is corrected with all63 original inputs unchanged. The assembly candidate is unexecuted; default caller and terminal remain unchanged.

See [caller contract](docs/X86_OWNER_LEASE_CALLER_V1.md), [qualification](compatibility/x86-owner-lease-caller-v1-static-qualification.json) and [replay material](validation/x86-owner-lease-caller-v1/checkpoint-248/REPLAY.md). HIA-only selection and a next-IRQ observation path are the next source steps.

## Checkpoint 247 — Cooperating HIA owner mutations

The new f25 entry performs park, take and owner publication under an exact held registration token. Its outcomes distinguish ordinary refusal, partial transfer without this call's publication, and failure after publication. All twenty-five parent functions are retained; no lease release is added.

Author and independent static reviews passed, including 314 supplied scenarios and 572 independent interference probes. Root compared both complete result bodies. The candidate remains unexecuted and separate from the default caller.

See [mutation contract](docs/X86_OWNER_LEASED_MUTATION_V1.md), [qualification](compatibility/x86-owner-leased-mutation-v1-static-qualification.json) and [complete replay material](validation/x86-owner-leased-mutation-v1/checkpoint-247/REPLAY.md). The next integration step is the real caller and physical frame lifetime through terminal return.

## Checkpoint 246 — Registration lease source and complete IRQ raw review

The HIA registration lease candidate initializes the concrete owner triad and guarded stack geometry, advances exact full-width epoch tokens without wrap/reset, and gates capture on the held token. Author and independent static reviews pass; the physical candidate remains unexecuted. Late-initialization and legacy-writer counterexamples are retained.

The existing IRQ SOURCE run now has complete independent raw review: 35,693,593 bytes and 1,564 rows with all 782 outcomes reproduced. Root verified every historical callback request and complete response through 775 finite checks. Completed producers and the successful full replay were not repeated.

See [registration lease](docs/X86_OWNER_REGISTRATION_LEASE_V1.md), [IRQ qualification](compatibility/native-task-owner-irq-eligibility-v1-source-qualification.json) and [complete replay material](validation/x86-owner-registration-lease-v1/checkpoint-246/REPLAY.md). Actual owner writers, frame lifetime and terminal return remain integration work.

## Checkpoint 245 — Physical owner capture source and complete owner raw review

The new HIA capture candidate reads the selected physical slot frame, constructs the 624-byte binding/frame output and publishes its marker last. Its full source passed author and independent static reviews: 5,162 checks plus 9,824 source-shape checks, and 29,500 independent checks. The candidate requires genuine registration and stable owner resources; it has not executed in a native or VM context.

The existing owner-plan SOURCE run now has complete independent raw review: 37,267,376 bytes and 818 rows. The full reader passed 1,365 checks; root receipt acceptance passed 1,491, covering the original 14 Git callback reads, 12 binary CREATE acknowledgements and 64 captured pages. SOURCE and archive producers were not restarted.

See [capture documentation](docs/X86_OWNER_BINDING_CAPTURE_V1.md), [owner-plan qualification](compatibility/task-owner-selected-plan-v1-source-qualification.json), and [complete replay material](validation/x86-owner-binding-capture-v1/checkpoint-245/REPLAY.md). Physical owner transactions, frame lifetime and default integration remain the next implementation obligations.

## Checkpoint 244 — HIA owner IRQ eligibility with original SOURCE evidence

The new three-readonly-view HIA component checks the complete owner binding B464, selected request Q304 and captured IRQ frame160. It derives the selected geometry from the old generation and explicit slot mapping, compares the full304/160-byte ranges, and applies the actual IRQ saved-register predicate. Its u32 result is a data status.

The first ordinary SOURCE run passed all three tests and all782 calls:162 data-eligible inputs and620 ordinary refusals. It made zero stores and opened zero loans. Root independently checked822 original-report conditions and24 process conditions, after complete staged-input, report, auxiliary-file and durable-process capture. The HIA component and driver also passed separate author and independent complete-input reviews; the complete raw reader passed12,760 static/data checks.

Physical owner provenance, stability across the same transaction, live IRQ return and default-runtime integration remain open. The full original IRQ raw streams will receive separate independent consumption. See [component documentation](docs/NATIVE_TASK_OWNER_IRQ_ELIGIBILITY_V1.md), [SOURCE qualification](compatibility/native-task-owner-irq-eligibility-v1-source-qualification.json), and [checkpoint evidence](validation/task-owner-irq-eligibility-v1/checkpoint-244/root-final.json).

## Checkpoint 243 — Owner-selected plans and complete constructor raw review

The new HIA owner-selected-plan component binds the aggregate, a complete owner binding, and the generated request before returning a numeric physical-frame candidate. Its first SOURCE run passed all three tests: 338 plan attempts contained 71 successes, 262 ordinary refusals and five pre-entry argument refusals. The 71 successes each received a separate retained logical-frame gate call, producing 404 actual VM calls and returns and 409 observed rows per stream. All successful outputs contained 304 bytes, totaling 21,584 stores; 427 loans were balanced. The core and driver each passed author and independent complete-input reviews.

The selected-request constructor now also has complete independent raw-data qualification: 19,967,130 original bytes and 320 rows, with 827 capture checks over 35 compressed pages. The finite result binds 155 real return contexts and five context-free admission refusals. Root restored all nine original public Git read replies and checked the 17 frozen inputs without repeating SOURCE or archive execution.

Owner-plan independent raw review and live physical-owner/IRQ integration remain open. Full Linux completion and every unrelated acceptance gate retain their previous state. See [checkpoint evidence](validation/task-owner-selected-plan-v1/checkpoint-243/root-final.json), [owner-plan documentation](docs/TASK_OWNER_SELECTED_PLAN_V1.md), and [the complete row map](validation/task-owner-selected-plan-v1/checkpoint-243/row-map.json).

## Checkpoint 242 — Complete gate raw review and constructor SOURCE

The selected-frame gate now has a complete original-data qualification. Its one SOURCE run produced 462 readonly calls: 45 selected addresses and 417 refusals. The separate data-only archive and frozen independent reader covered 64,339,946 raw bytes, 924 rows, 109 original compressed pages and 19 actual binary CREATE acknowledgements. All 2,127 capture checks passed; root verified the finite result against 17 complete inputs and restored 21 original Git read replies. The gate performs zero stores.

The selected-request constructor's first actual SOURCE run also passed all three tests. Its 102 attempts comprise 58 successful 304-byte requests, 39 ordinary refusals and 5 argument-admission refusals. Each success received one separate gate call, giving 155 VM calls and returns, 160 recorded attempts, 17,632 stores and 125 balanced ledger loans. Root completed 376 report checks and 24 process-binding checks. Complete constructor raw-data review remains pending.

The new constructor SOURCE driver is `tests/task_aggregate_selected_request_source_v1.py`. The [checkpoint 242 evidence map](validation/task-aggregate-selected-return-v1/checkpoint-242/row-map.json) retains all material and the original failed invocations without converting them into successes. Updated component documents and qualification files describe their exact scope. Physical owner mappings, native/default-runtime integration and the remaining Linux gates continue to be open.

## Checkpoint 241 — HIA selected-return request constructor

The new `native_task_aggregate_selected_request_v1` constructs the complete 304-byte selected-return request from the validated aggregate. It writes every output byte once on success and leaves the entire output unchanged on ordinary refusal. The closed 111,094-byte component preserves the complete selected-frame gate closure and fits the original budgets; its constructor requires three active frames.

Root reproduced the complete 14,760-check source/reference result and the independent 7,269-check result. The fixture has 58 ready requests, 39 ordinary refusals and five pre-entry argument refusals. A new ordinary SOURCE driver is the next execution step; this checkpoint records static and finite-data validation. The real owner's versioned callback and dispatcher bindings remain integration work.

See [constructor contract](docs/TASK_AGGREGATE_SELECTED_REQUEST_V1.md), [qualification](compatibility/task-aggregate-selected-request-v1-source-qualification.json), and [checkpoint evidence](validation/task-aggregate-selected-request-v1/static-r1/root-result.json).

## Checkpoint 240 — Readonly aggregate selected-frame gate executed in SOURCE

The new HIA entry `native_task_aggregate_selected_frame_v1` validates the 1,960-byte aggregate, selected RUNNING task, logical TLS owner, all 18 full-u64 request words and the complete 160-byte frame. It returns the numeric selected frame address and performs zero stores. The complete component fits the unchanged 131,072-byte and four-frame SOURCE limits.

The first actual SOURCE run completed with exit code 0: three tests, 462 calls and returns, 45 frame addresses, 417 expected refusals, and eight rejected observer mutations. The original process, report, inputs and logs are retained. Full independent replay of the two raw streams (924 rows, 64,339,946 bytes) is the next step. Native selected return and default runtime adoption remain open.

See [gate contract](docs/TASK_AGGREGATE_SELECTED_FRAME_V1.md), [actual SOURCE qualification](compatibility/task-aggregate-selected-frame-v1-source-qualification.json), and [checkpoint evidence](validation/task-aggregate-selected-frame-v1/source-r1/root-result.json).

## Checkpoint 239 — Complete aggregate raw review and executed boundary cases

Both aggregate SOURCE campaigns now have complete original-data qualification: 667 original rows plus 136 boundary rows, totaling 78,282,087 bytes across five streams. The boundary run completed once with 68 calls/returns; two independent readers agree on every record and its original report. All 7,978,096 compressed bytes were retained through 126 original pages, 24 binary CREATE acknowledgements and 24 full UTF8 packet GETs. This checkpoint repairs strict eight-field stat validation without losing wide nanosecond values, and the observer error expectation that must follow the original driver's earlier instruction-bound guard. First failures and runtime recovery records remain available. Native/default-runtime integration and whole Linux acceptance remain open.

Evidence: [root result](validation/task-aggregate-source-v1/source-boundary-r1/root-result.json), [root row map](validation/task-aggregate-source-v1/source-boundary-r1/root-row-map.json), [root final](validation/task-aggregate-source-v1/source-boundary-r1/root-final.json), [reading guide](validation/task-aggregate-source-v1/source-boundary-r1/root-guide.md).


## Checkpoint 238 — Aggregate ownership SOURCE execution and reproducible tooling

The aggregate ownership HIA SOURCE run completed once with exit 0 and five passing framework tests. Complete original reports, thirteen process durable files, stream EOFs, directory inventory and stable raw metadata are qualified. The actual counters are 135 parses, 578 calls, 554 returns, 8,656,417 instructions, 382,079 blocks, 1,176,945 loads and 170,308 stores. The three raw outputs total 65,866,547 bytes; their complete byte capture and independent 667-row semantic replay remain pending. This checkpoint adds 23 repository source, tooling, test and qualification files, including the manual SOURCE CI entry and separate 34-case boundary fixture. CI and the supplement have not yet run. Historical transport failures remain in the evidence; successful writes and the SOURCE producer were not repeated. Native execution, physical ownership/reclamation and full Linux completion remain open.

Evidence: [root result](validation/task-aggregate-source-v1/source-r1/root-result.json), [root row map](validation/task-aggregate-source-v1/source-r1/root-row-map.json), [root final](validation/task-aggregate-source-v1/source-r1/root-final.json).

## Checkpoint 237 — HIA wide-memory source: compiler capacity bound repaired

Selected **HIA wide-memory capacity-v2 source** is now pinned under `toolchains/hia-wide-memory-v1/`: nine source files plus the current qualification. The new ordinary-memory profile adds unaligned little-endian 64-bit load/store with full-range and borrow checks. The original 10,000-instruction compiler limit is preserved. The first candidate derived 10,026 instructions; the selected constant-emission packing proves an upper bound of **9,984**, with at least 16 spare instructions. Root reproduced **38,796** capacity checks and the independent **438 source + 4,284 mathematical** checks, with whole expected-result equality. Earlier **20,223 / 51,170** source checks and **14,751** full archive recovery checks are retained.

The new compiler body, policy, generated frame shape and native execution remain pending. The old Onto 65,536-instruction / 8,192-block workload remains blocked. Full-Linux and existing completion status fields are preserved. See the [implementation guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/hia-wide-memory-v1/source-only/README.md) and [current source qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/compatibility/hia-wide-memory-v1-source-qualification.json).

Evidence: [root result](validation/hia-wide-memory-v1/source-only/root-result.json), [root row map](validation/hia-wide-memory-v1/source-only/root-row-map.json), [root final](validation/hia-wide-memory-v1/source-only/root-final.json).

## Checkpoint 236 — Complete task raw observations and aggregate-owner HIA plan

The task-slot R2 raw observations are now complete: three actual gzip files contain 624 records and 7,012,164 raw bytes. An independent data consumer verified all 535 target cases, 79 language records, ten observer refusals, exact counters, and 394 integers above the JavaScript safe range, while retaining actual entered-failure effects. This checkpoint also adds the six-file aggregate-owner HIA planner package with 1,671 reproduced static checks plus 84 root checks. Its separate SOURCE execution, physical reclamation, old selected-return integration, and native/default-runtime qualification remain pending. [Implementation and replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/task-terminal-slot-rearm-v1/source-r2-raw/README.md).

Evidence: [root result](validation/task-terminal-slot-rearm-v1/source-r2-raw/root-result.json), [root row map](validation/task-terminal-slot-rearm-v1/source-r2-raw/root-row-map.json), [root final](validation/task-terminal-slot-rearm-v1/source-r2-raw/root-final.json).

## Checkpoint 235 — Consumed task-slot rearm R2 SOURCE qualification

Consumed task-slot rearm now has one completed R2 SOURCE run: 535 target cases (144 admissions, 391 refusals), 79 language fixtures and 10 observer controls, with five actual unittest methods and zero failures/errors. Root verified the exact seven staged files and eighteen complete execution originals, including the unchanged process request, 753-byte unittest log, real empty logs and all 48 collector calls. Eleven frozen source/model/fixture files and a separate current qualification bring the retained source set to 1,062 paths. The 412-check aggregate review identifies the next integration requirement: new task generations must keep copied identity, saved frame, TLS ownership and real accounting coherent. [Current qualification and limits](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/task-terminal-slot-rearm-v1-source-qualification.md). Raw-body and per-record qualifications, native/default integration and whole-Linux acceptance remain open.

Evidence: [root result](validation/task-terminal-slot-rearm-v1/source-r2/root-result.json), [root row map](validation/task-terminal-slot-rearm-v1/source-r2/root-row-map.json), [root final](validation/task-terminal-slot-rearm-v1/source-r2/root-final.json).

## Checkpoint 234 — Complete Hex SOURCE raw archives

The complete Hex SOURCE raw outputs are now losslessly archived: **6 streams, 23,645,304 raw bytes, 5,744 LF rows, 1,558,772 gzip bytes, 29 original gzip pages and 9 actual binary objects**. Root replay reproduced all **513 byte checks**, including complete hashes, gzip CRC/ISIZE and LF counts. The corpus gzip is preserved in four contiguous parts; its whole Git identity is explicitly computed-only. The data-only archive process ran once and returned exit 0; the SOURCE producer was not rerun. The [archive replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/linux-hex-source-raw-archives-v1/hex59-r1/REPLAY.md) and updated [Hex qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/linux-hex-source-qualification.md) provide the reconstruction entry points. All **1,050 retained source pins** and global completion gates remain unchanged.

Evidence: [root result](validation/linux-hex-source-raw-archives-v1/hex59-r1/root-result.json), [root row map](validation/linux-hex-source-raw-archives-v1/hex59-r1/root-row-map.json), [root final](validation/linux-hex-source-raw-archives-v1/hex59-r1/root-final.json).

## Checkpoint 233 — HIA Hex bounded-source execution and original evidence

The HIA Hex bounded-source increment adds 58 canonical files and retains one shared compiler lock: 59 frozen inputs / 742,311 bytes, including 23 pinned Linux reference files. Its three entry points cover low-byte hex classification, ordered hex decoding and lowercase binary-to-hex encoding with live alias effects. One actual PREP and one actual SOURCE process completed successfully; SOURCE passed 20 tests with zero failures or errors, 5,622 calls, 5,616 returns and six intentional nonreturns with their real memory effects. Root checks reproduce the complete static results and qualify the complete actual PREP/SOURCE outputs and process records. The unchanged SOURCE limits remain 65,536 instructions and 8,192 blocks per call. All 1,050 retained source pins will be checked on the final publication tree. Six raw streams account for 23,645,304 reported bytes / 5,744 LF rows; their independent full-body archive remains pending. Native, constant-time, default kernel integration and full Linux qualification remain open; the 17 global gate statuses are unchanged. See [Hex qualification](docs/linux-hex-source-qualification.md) for the exact caller contract and evidence boundary.

Evidence: [root result](validation/native-linux-hex-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-hex-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-hex-v1-20261223/source-r1/root-final.json).

## Checkpoint 232 — Qualified standalone Onto20 repository command

A fresh invocation of the complete repository CLI passed all 20 original Onto source tests with 78 exact inputs, zero errors and zero failures. The root verified 19 original files / 269,445 bytes / 20 pages, 366 capture checks, 38 entry checks, the unchanged 146-check SOURCE reader and 24 process checks. The 354-check static result and exact Make inverse preserve prior command bodies. Six fresh raw-file identities match the already fully archived 40,494,573 bytes and 5,415 rows through 73 explicit bindings; those existing bytes are reused. The canonical launcher, guide and standalone Make target are now available. The original performance budget remains BLOCKED, and the root Makefile, Bitremap launcher and frozen HIA inputs remain unchanged.

Evidence: [root result](validation/linux-bitmap-onto-source-cli-v1/r1/root-result.json), [root row map](validation/linux-bitmap-onto-source-cli-v1/r1/root-row-map.json), [root final](validation/linux-bitmap-onto-source-cli-v1/r1/root-final.json).

## Checkpoint 231 — Complete Onto78 raw observations and independent gzip replay

The existing Onto78 SOURCE outputs now have complete lossless raw archival: 40,494,573 original bytes and 5,415 rows reconstruct from 1,837,632 gzip bytes. Root independently replayed all six complete streams with 515 original-page, binary-ACK and byte checks; 14 report/process originals passed 266 capture checks, 58 report checks and the unchanged 23-check process verifier. Nine actual binary objects preserve all compressed bytes, with ordered corpus/properties parts. Recovery retains 90 known original H records and explicitly preserves the earlier unknown goldens-read and lost ordinary Git-response boundary. No SOURCE or archive producer was restarted. All 990 retained source paths and the original Onto performance contract remain unchanged.

Evidence: [root result](validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-result.json), [root row map](validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-row-map.json), [root final](validation/linux-bitmap-source-raw-archives-v1/onto78-r1/root-final.json).

## Checkpoint 230 — HIA bitmap_onto: actual 20-test SOURCE qualification

Qualified the frozen HIA `bitmap_onto` implementation for its 32-bit and 64-bit word models under the explicitly selected `onto-source-correctness-v1` profile. The actual isolated SOURCE run passed **20 tests / 0 errors / 0 failures**; all **78 input files / 1,554,768 bytes** retained their exact contents and modes. The implementation itself has **7 functions / 36 blocks / 210 instructions** in one HIA source file.

The root independently restored **17 complete original files / 192,502 bytes / 18 pages**, passed **328 capture checks**, replayed all **146 functional checks**, and verified **24 process checks plus 6 additional bindings**. Actual interpreter totals were **87 parses / 5,202 calls / 5,186 returns**, with all **16 controlled nonreturns** retaining their observed counters. The two original stage writes, one PREP process and one SOURCE process are bound to their immutable originals and were not repeated.

Six raw streams report **5,415 rows / 40,494,573 bytes**. Their complete before/after metadata matches the SOURCE report; the full-body archive remains a separate pending checkpoint. The original **65,536 instruction / 8,192 block** performance contract remains **BLOCKED**; this SOURCE qualification uses the explicit **524,288 / 65,536** correctness profile. Native, guest, default-runtime and full-Linux qualification remain open.

Publishes **77 new canonical paths**, preserves the shared toolchain lock and verifies **990 retained source paths**. See the [current qualification](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/docs/linux-bitmap-onto-source-qualification.md) for the admitted caller domain and the exact relationship to the immutable authoring snapshot.

Evidence: [root result](validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-onto-v1-20261223/source-r1/root-final.json).

## Checkpoint 229 — Complete bitmap_fold SOURCE originals

The six original bitmap_fold SOURCE observation streams are now retained and independently replayed in full: **46,319,143 original bytes, 3,978 LF rows and 4,463,069 gzip bytes**. Root checked all 73 fixed-version binary pages, fifteen actual binary CREATE acknowledgements and all six complete expected byte-verification results (696 checks), with 55 additional bindings to the unchanged original SOURCE identities and metadata.

The original archive process and its fourteen report/runtime files (62,866 bytes) pass 58 report and 25 process checks. Four complete gzip objects and two ordered multipart streams retain their actual publication boundaries. The original SOURCE campaign was not rerun; all 913 pinned source paths and existing Linux acceptance statuses are preserved. See the [complete archive and replay guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/main/validation/linux-bitmap-source-raw-archives-v1/fold69-r1/README.md).

Evidence: [root result](validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-result.json), [root row map](validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-row-map.json), [root final](validation/linux-bitmap-source-raw-archives-v1/fold69-r1/root-final.json).

## Checkpoint 228 — Linux bitmap_fold source20 with live overlap and complete phase records

The new 32/64-bit bitmap_fold HIA subject passes all twenty original source methods: 37 parses, 3,846 calls and 3,840 returns, plus six deliberate fuel/checked-shift nonreturns. The 69 frozen inputs retain 1,117,617 bytes, including 68 new paths and one unchanged shared lock. Complete PREP18/SOURCE17 phase captures, exact process authority, the corrected physical-log-mode reader and independent semantic/cost reviews are preserved. Full-domain bounds remain 64,273 instructions / 8,047 blocks under unchanged 65,536 / 8,192 limits. Six raw streams bind 46,319,143 bytes and 3,978 reported rows; independent full-body archival is the next data-only step. Native, guest, default-route and whole-Linux gates retain their current states.

Evidence: [root result](validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-fold-v1-20261223/source-r1/root-final.json).

## Checkpoint 227 — AndNot source outputs preserved as complete byte archives

The six existing AndNot SOURCE20 outputs now have complete lossless archives: 882,885 gzip bytes reconstruct 19,740,201 original bytes and 2,471 lines. Root independently replayed all six entire results against the original source-report identities. The evidence retains 18 original compressed pages, seven actual binary CREATE acknowledgements, 334 capture/byte checks, twelve exact metadata-pair checks, and the complete report plus thirteen durable files (63,032 bytes). Five gzip objects were created whole; corpus retains two actual parts and a computed whole identity. The one data-only archive job succeeded without rerunning SOURCE20. All 845 retained source paths and every whole-kernel, syscall and source-family status remain unchanged.

Evidence: [root result](validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-result.json), [root row map](validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-row-map.json), [root final](validation/linux-bitmap-source-raw-archives-v1/andnot68-r1/root-final.json).

## Checkpoint 226 — Complete bitmap source observation archives

Closed complete-byte retention for all four Bitremap adapter and six WeightAnd source streams: 22,124,489 gzip bytes recover exactly 229,604,620 original bytes and 43,460 newline-terminated records. Root and independent collector obtained identical full results for all ten files, with 2,695 archive checks, 345 original pages and 63 actual binary CREATE acknowledgements. Ordered binary parts, complete original capture capsules, source/process evidence, pinned decoders and licenses are preserved with a replay manifest. Seven gzip files have whole-blob CREATEs; three are retained as exact ordered parts with explicitly computed whole identities. This is data preservation of existing qualified source results; no source suite, native kernel or guest was rerun. All 845 retained source paths and all existing kernel gates remain unchanged.

Evidence: [root result](validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-result.json), [root row map](validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-row-map.json), [root final](validation/linux-bitmap-source-raw-archives-v1/bit76-weight63-r1/root-final.json).

## Checkpoint 225 — Explicit repository bitmap source entry

Added an explicit repository Makefile, the Bitremap adapter source launcher, and usage documentation. The new launcher was executed once over the unchanged 76-source closure: all 16 methods passed, zero errors/failures, and exactly four project modules loaded. Independent replay checks 19 complete original files (751,188 bytes, 28 fixed pages), all 406 original-file checks, 144 functional checks, 78 complete-source checks, 24 process checks plus seven additional process checks, and four raw-file metadata pairs. All four raw content identities match the earlier qualified source run. The largest existing raw observation archive is still being retained separately. This increment also attaches the completed WeightAndNot SOURCE20 collector index and finite receipts. Existing kernel, syscall and native/guest statuses are unchanged.

Evidence: [root result](validation/linux-bitmap-repository-source-entry-v1/source-r1/root-result.json), [root row map](validation/linux-bitmap-repository-source-entry-v1/source-r1/root-row-map.json), [root final](validation/linux-bitmap-repository-source-entry-v1/source-r1/root-final.json).

## Checkpoint 224 — HIA bitmap_weight_andnot SOURCE20

Added both HIA `bitmap_weight_andnot` word profiles with 68 canonical source files (1,346,871 bytes). One actual SOURCE20 run passed all 20 tests with zero errors or failures: 12 parses, 2,444 calls, 2,438 returns, 2,372,834 instructions, 235,312 blocks and 288,264 loads; zero stores or internal calls. The six expected nonreturns cover the frozen fuel and checked-shift controls.

The root review verified 18 complete original files (207,169 bytes, 19 fixed-version pages), 122 functional checks, 347 original-file checks, the unchanged 24 process checks and 21 additional bindings. A result-reader mismatch was corrected at four identity calls on two lines: both original log files are mode `0600`. The original reader failure, exact inverse and independent 45-check review are retained; the original producer and captured bytes are unchanged.

All 774 previously registered source paths are preserved; the retained source set now contains 842 paths. The six raw streams have complete original metadata (19,740,201 bytes and 2,471 reported rows); complete body archives remain pending. Native, boot and full-Linux gates keep their previous states.

Evidence: [root result](validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-weight-andnot-v1-20261223/source-r1/root-final.json).

## Checkpoint 223 — Qualify HIA bitmap_weight_and source controls

Adds the two HIA bitmap_weight_and word profiles and 63 exact canonical source, ABI, Linux-reference and test files. One actual SOURCE20 process passes all 20 methods with five project modules and unchanged source identities. The readonly paired-capture contract supports both 32-bit and 64-bit word profiles, full-width right offsets, low-32-bit unsigned bit counts, readonly overlap and a 32,768-bit admitted bound.

The typed interpreter records 55 parses, 5,122 calls, 5,116 returns, 5,752,718 instructions, 568,510 blocks and 699,024 loads, with zero stores or internal calls. The six expected nonreturns are two instruction-budget cases, two block-budget cases and two checked-shift mutants. Static maxima remain 64,563 instructions and 6,153 blocks within the unchanged 65,536/8,192 limits.

Root independently verifies 18 complete original files (322,207 bytes; 21 fixed-version pages), 111 frozen functional checks, 357 original-file checks, 24 unchanged process checks, 13 additional process checks and 54 raw-metadata checks. The first staging write timeout, later confirmed absence and successful fresh create remain separate. All 711 previously retained source paths are preserved; the final retained source set has 774 paths. The unchanged numeric-token reader is also exposed beside the preceding checkpoint's original-file consumers.

Six raw JSONL streams total 60,078,924 bytes by original before/after metadata, with 5,310 rows reported by the frozen source auditor. Their full-body archive remains pending. Compiler, native subject, guest and boot execution are not added by this source phase; whole-system, syscall, source-family and full Linux gate statuses remain unchanged.

Evidence: [root result](validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-weight-and-v1-20261223/source-r1/root-final.json).

## Checkpoint 222 — Qualify bitmap_bitremap adapter source controls

Qualifies the bitmap_bitremap adapter and its source controls with one actual SOURCE16 run: all 16 tests pass, 76 source identities remain unchanged, and four project modules execute. The eleven new canonical files preserve the two complete readonly roots, signed low-32-bit scalar normalization, eight alignment offsets, and the distinction between admitted minus-22 results and refused observations. The previously qualified 65-file HIA implementation is retained without rerunning SOURCE20.

Root independently verifies 17 complete original files (713,176 bytes; 26 fixed-version pages), 138 frozen functional checks, 368 original-file checks, 24 unchanged process checks, 12 additional process checks, and 24 metadata checks. The original preparation metadata timeout and successful later readonly recovery remain separate. All 700 previously retained source paths are preserved; the resulting retained source set has 711 paths.

Compiler, decoder, gate, guest, native subject execution, and physical-address alias execution remain unexecuted in this phase. The four generated JSONL streams total 169,525,696 bytes by original before/after metadata; their 38,150 rows and Git identities remain report values, and full-body archival is pending. Existing native, boot, concurrency, upstream-test, workload, and full Linux completion gates retain their prior status.

Evidence: [root result](validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-result.json), [root row map](validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-row-map.json), [root final](validation/native-linux-bitmap-bitremap-v1-20261223/native-adapter-source16-r1/root-final.json).

## Checkpoint 221 — Retire the duplicate Pos native execution plan

Retires the unexecuted private Pos BUILD/HOST/SAVED plan after reproducing 829 shared29 equivalence checks and 114 complete original Git request/response serializations. The separately published shared route records 5,316 cases across eight offsets: 42,528 native calls, 21,264 per export, and 42,528 saved observations rechecked. All 72 original Pos sources remain byte-identical; 59 enter shared BUILD and 13 remain supporting files. A fresh 163-path comparison binds these sources and shared reports to the current main tree.

The private PREP remains FAILED due to its original syntax error, and its two-byte repair remains unexecuted. This change adds the reviewed retirement record and preserves all 700 source paths. It does not repeat native execution or claim new reads of the shared binary/gzip bodies or process authority artifacts; the original retention gap remains explicit.

Evidence: [root result](validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-result.json), [root row map](validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-row-map.json), [root final](validation/native-linux-bitmap-pos-to-ord-v1-20261223/shared29-plan-retirement/root-final.json).

## Checkpoint 220 — Qualify HIA bitmap_bitremap source controls

Qualifies the two HIA bitmap_bitremap word profiles with the actual independent SOURCE R2 run: 20 tests, zero failures/errors, 65 unchanged source inputs and five executed project modules. Root independently reproduces all 146 frozen functional checks and 24 original process checks, verifies all 17 complete files (183,490 bytes; 18 fixed-version pages), and checks all 73 original H response records. The 64 new canonical paths retain the existing toolchain lock and all 636 previously pinned source paths.

The original failed R1 auditor run, its five refused traceback self-reads, the unchanged PREP/old-auditor binding, and the separately installed one-expression R2 repair remain distinct. The six JSONL bodies total 119,445,223 bytes and have metadata verification only. Native adapter execution and full Linux acceptance remain open.

Evidence: [root result](validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-result.json), [root row map](validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-row-map.json), [root final](validation/native-linux-bitmap-bitremap-v1-20261223/source-controls-r2/root-final.json).

## Checkpoint 219 — Replace whole-state replay and complete original log archives

The completed independent mathematical replay checks all 26,624 recorded Replace observations and 53,248 journal events across eight alignments. It retains sequential whole-word semantics, later-word alias feedback, low-32-bit counts and unmasked final-word behavior. The complete before-and-after arena comparison covers 9,165,760 bytes; every alignment preserves the same argument sequence.

Both data-only jobs exited successfully. Their 28 complete text originals total 133,519 bytes. The two original logs contain 40,192,376 bytes and are retained as 3,962,541 compressed bytes. Full decompression verifies the original SHA256, byte count, line count, terminal newline and gzip CRC32/ISIZE. Root review also verifies all 61 original fixed-version compressed pages and ten actual binary CREATE acknowledgments. The journal archive is one whole Git blob; the observations archive has nine ordered binary parts with a verified whole-byte identity.

The original SSH transport error and the separately issued successful recovery read remain available. This checkpoint adds reproducible evidence for the native qualification from checkpoint 214. It preserves the concurrent changes through 37d9b53 and all 636 tracked source paths. Default runtime, syscall completeness and full Linux acceptance retain their existing gates.

Evidence: [root result](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-result.json), [root row map](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-row-map.json), [root final](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/host-followups-r1/root-final.json).

## Checkpoint 218 — actual device/string integration in runtime103

The device-preparation coordinator and complete HIA string provider now run in
an explicit 103-object kernel image. It preserves all 101 original objects and
25 assembly call sites. Complete ELF64/ELF32 text, metadata, relocation and
physical bindings pass, as do all four original positive stack proofs and six
rejection controls against copies of the actual images.

One candidate image passes **34 actual guest boots**, **1,074 syscall entries**,
**1,068 returns**, **722 CPL3 timer IRQs** and 32 timer corruption controls.
Separate saved readback passes all 34 cases with no new boots. The complete
build and guest JSON reports are retained losslessly as gzip files. Strict
postqualification checks and the full current **83-target** matrix remain
distinct from these four guest campaigns; default selection remains 101.

Details: [runtime103 qualification](docs/native-disk-init-device-prepare-string-v1-qualification.md).
Evidence: [original summary](validation/native-disk-init-device-prepare-string-v1-20261225/runtime-r2/qualification-summary.json).

## Checkpoint 217 — device preparation composed with the native HIA string object

A versioned device-preparation coordinator now calls the complete, unchanged
HIA string object to clear the real 256-byte RAM device context. It preserves
exact 512/256-byte admission, full-width refusal, the original three runtime
publications and modulo-64-bit counter behavior. Nonzero provider status is
returned before any runtime publication.

The ordinary two-object graph passes original sealed prelink24 admission,
four deterministic subject compiles, complete text/ABI/relocation binding and
an 11,488-byte transitive stack requirement. Actual qualification passes
**4,048 production calls**, **29 protected-memory calls**, five compiled
controls and independent saved replay. All seven provider exports remain in
the image; the provider object is byte-identical to its standalone qualification.
Default-image selection remains a separate integration gate.

Details: [device/string composition](docs/native-disk-init-device-prepare-string-v1.md).
Evidence: [component checkpoint](validation/native-disk-init-device-prepare-string-v1-20261225/component/summary.json).

## Checkpoint 216 — public bitmap runner integration and native rank qualification

The shared native runner now exposes 29 components, adding `bitmap_pos_to_ord`
and `bitmap_replace` through four registration changes while retaining all
original machine/observation functions and previous alignment behavior.
The public Make entry completes **42,528 rank calls and 26,624 replacement
calls**, followed by independent saved replay of every observation. The rank
campaign closes its pending host-native execution step; replacement reproduces
the preceding private-candidate result through the public shared runner.

All **280 historical static controls**, eight new integration controls,
17 original observer controls and 25 original replay controls pass. Historical
comparisons use exact full-source inverses; separate controls inspect the live
29-component implementation and reject altered inverses. Existing whole-Linux
and default-runtime acceptance states are preserved.

Details: [shared bitmap integration](docs/native-linux-bitmap-shared-integration.md).
Evidence: [original reports and summary](validation/native-linux-bitmap-shared-integration-20261225/checkpoint/summary.json).

## Checkpoint 215 — native HIA byte and intrusive-list primitives

Added fourteen ordinary native HIA exports: seven byte/string operations and
seven intrusive-list operations. Byte primitives pass **81,729 native calls**,
**81,685 exact pinned Linux C comparisons** and **70 protected-memory calls**.
Lists pass **9,961 native calls**, including 48 continuous randomized histories,
**50 protected-memory calls** and four compiled incorrect-implementation controls.
Both complete objects pass sealed prelink admission, byte-identical double
compilation, complete loaded-text checks and the unchanged 64 KiB stack policy.

Saved replay independently reconstructs stack bounds from ELF and rechecks every
retained observation. Five stack controls and eleven string-report controls
reject corrupted summaries without loading a subject. A new matrix workflow
repeats both modules' native and replay gates. Default-runtime adoption and
whole-Linux acceptance remain open.

Implementation: [byte/string primitives](docs/native-linux-string-v1.md),
[intrusive lists](docs/native-linux-list-v1.md). Results:
[string checkpoint](validation/native-linux-primitives-20261225/string-v1.json),
[list checkpoint](validation/native-linux-primitives-20261225/list-v1.json).

## Checkpoint 214 — bitmap_replace ordinary native execution and saved readback

Qualified the frozen bitmap_replace 32/64 HIA implementation through actual PREP, BUILD, HOST and SAVED. PREP measured 125 source files, 52 parsed Python files and 9 qualified tools. BUILD completed two subject compiles and one Core admission gate, producing two exports, 672 ABI bytes and 18,353 machine-text bytes; the maximum stack frame is 22,240 bytes within the existing 65,536-byte bound.

HOST completed 26,624 machine calls across 3,328 cases and all eight byte offsets, with 13,312 calls per export. The single sealed load matched the entire compiled text. Complete root and guard comparison covered 4,582,880 bytes per state. SAVED rechecked the same calls with zero new compilers, decoders, library loads or subject calls.

The 87 complete original files total 2,656,250 bytes and include all 52 process durable files. Eleven independently captured opaque artifact paths are backed by eight original binary Git CREATE acknowledgements. Collector recovery and unknown transient receipts remain explicitly recorded. The 40,192,376 raw log bytes retain exact HOST/SAVED metadata; full archival and independent numerical replay remain pending.

All 607 existing source/test/reference paths are retained. Global source-family, syscall and gate statuses retain their previous values; default runtime integration, inventory completion and full rewrite completion remain false.

Evidence: [root result](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-result.json), [root row map](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-row-map.json), [root final](validation/native-linux-bitmap-replace-v1-20261223/ordinary-native-r2/root-final.json).

## Checkpoint 213 — bitmap_pos_to_ord native adapter source controls

Qualified the bitmap_pos_to_ord native adapter's 72-file source snapshot, retaining all 61 previously qualified files and adding 11 adapter, control, fixture and documentation paths. The actual PREP and SOURCE16 runs succeeded; all 16 tests passed with 0 errors and 0 failures across 4 project modules and 42,528 corpus observations. Independent root checks passed 166/132 functional assertions and 26/26 process assertions. All 34 original files (1,592,172 bytes) are preserved through complete captures: 25 actual fixed-version binary pages and 30 actual batch-read files, with both 13-file process directories retained. The initial staging ENOSPC and successful exact-request retry remain recorded; the cause is unestablished and no cleanup was performed. Four raw streams have verified metadata totaling 83,879,238 bytes and 44,136 reported rows; their full bodies await archival. Ordinary native compilation, machine-code execution and guest qualification remain pending for this component. All 607 tracked source paths and all whole-kernel acceptance states are retained.

Evidence: [root result](validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-result.json), [root row map](validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-pos-to-ord-v1-20261223/adapter-source-r1/root-final.json).

## Checkpoint 212 — bitmap_replace native adapter source controls

Qualified the bitmap_replace native adapter's 64-file source snapshot, retaining all 53 previously qualified files and adding 11 adapter, control, fixture and documentation paths. The actual corrected PREP and SOURCE16 runs succeeded; 16 tests passed with 0 errors and 0 failures across 4 project modules and 26,624 corpus observations. Independent root checks passed 118/115 functional assertions and 26/26 process assertions. All 34 original files (1,394,161 bytes) are preserved through exact complete captures, including both 13-file process directories and explicit empty SOURCE stdin. The original failed R1 preparation, narrow guard fixes, complete inverses and reader diagnostics remain available. Four raw streams total 39,189,658 bytes and 28,035 reported rows; full raw bodies await archival. Ordinary native compilation, machine-code execution and guest qualification remain pending. All 596 tracked source paths and all whole-kernel acceptance states are retained.

Evidence: [root result](validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-result.json), [root row map](validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-row-map.json), [root final](validation/native-linux-bitmap-replace-v1-20261223/adapter-source-r2/root-final.json).

## Checkpoint 211 — bitmap_pos_to_ord source implementation and 20 controls

The `bitmap_pos_to_ord` implementation and its bounded source controls are qualified. This checkpoint adds **60 source, test and reference files** and retains the existing compiler lock, for **61 exact source files and 1,386,853 bytes**. The two HIA functions contain 38 blocks and 250 instructions. The read-only interface counts set bits strictly before a set position, preserves the `-1` missing-position result separately from `-22` admission refusal, and enforces the fixed 4,096-byte / 32,768-bit bounds.

The unique PREP and SOURCE20 processes both complete successfully. All **20 tests pass**, including 128 literal cases. Root verifies **420 PREP functional checks, 143 SOURCE functional checks and 50 process checks**. Complete original capture covers 35 files, 998,609 bytes and 47 fixed-version pages. Both staged-part versions are matched without rounding their original metadata words. SOURCE retains its original omitted CPU and stdin fields and twelve durable files.

The source VM records **67 parses, 6,886 calls, 6,880 returns, 2,539,357 instructions, 252,790 blocks and 207,634 loads, with zero stores**. Six classified nonreturns are retained in those totals. The maximum ordinary path is 46,224 instructions and 4,115 blocks, within the unchanged 65,536 / 8,192 limits. Static source, outer-program, reader and staging reviews remain separately reproducible from their complete frozen inputs.

The six raw streams total 37,029,534 bytes; their complete original metadata is retained and their full-body archive is pending. Native adapter qualification is the next implementation step. This checkpoint adds no machine-code compilation, native subject call or guest execution. All 585 tracked source paths are checked in the final tree; whole-kernel family, syscall, gate and completion states are preserved.

Evidence: [root result](validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-result.json), [root row map](validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-row-map.json), [root final](validation/native-linux-bitmap-pos-to-ord-v1-20261223/source-r1/root-final.json).

## Checkpoint 210 — bitmap_cut complete original-log archive

The qualified `bitmap_cut` native run now has a complete archive of both original logs: **45,200,408 raw bytes**, stored as two gzip files totaling **1,779,056 bytes**. The isolated archival process counts **72,704 journal rows and 36,352 observation rows**, verifies the complete decompressed identities and CRC values, and compares every decompressed byte directly with the original file descriptor.

Root verification passes 257 static checks, 26 archive checks and 25 process checks. The complete original record set comprises 16 files, 1,837,001 bytes, 42 fixed-version pages and 74 file responses. All 81 collected read-only requests are bound to their exact originals. Both compressed Git objects have actual create acknowledgments, supported by complete reversible opaque transport readback. The collector's later tool reset and the finite recovery records are retained explicitly.

Independent mathematical reanalysis of individual log rows remains open. This data-only phase adds no compiler, decoder, subject execution or guest run. All 525 tracked source paths and the whole-kernel acceptance states are retained.

Evidence: [root result](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-result.json), [complete row map](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-row-map.json), [root final](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/root-final.json), [journal archive](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/journal.jsonl.gz), [observation archive](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/raw-archive-r1/observations.jsonl.gz).

## Checkpoint 209 — bitmap_cut four-phase ordinary-native qualification

The 32-bit and 64-bit `bitmap_cut` exports now complete the actual PREP, BUILD, HOST and independent SAVED phases. Two subject compilations and one admission gate produce 38,466 bytes of machine text; the maximum 28,768-byte stack remains within the existing 65,536-byte budget. One sealed library load completes **36,352 calls across 4,544 cases and eight offsets**. The independent saved pass rechecks every call with no additional compilation, decoding, library loading or subject calls.

Root verification covers 428 functional checks and 100 process checks. All 87 critical, binary and durable original files are preserved: 2,953,558 bytes, 116 fixed-version pages and 290 original file responses. The 11 binary artifacts total 778,234 bytes, bound to eight distinct actual Git create acknowledgments and the complete original reversible binary transport. Four original read-only preparation errors remain in the evidence; no producer was rerun.

The two raw observation logs total 45,200,408 bytes. Their complete metadata remains unchanged across HOST and SAVED; full log archival and independent newline enumeration are the next evidence boundary. All 525 tracked source paths are retained. The shared runner, public component registration and whole-kernel acceptance statuses remain unchanged.

Evidence: [root result](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-result.json), [complete row map](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-row-map.json), [root final](validation/native-linux-bitmap-cut-v1-20261223/ordinary-r1/root-final.json).

## Checkpoint 208 — bitmap_replace source implementation and original execution evidence

The 32-bit and 64-bit `bitmap_replace` HIA exports now pass the actual 20-test source qualification. Their 53-file input set contains 52 new paths and the unchanged compiler lock. The operation uses one bounded 16 KiB arena with four 4 KiB bitmap prefixes; complete-word replacement, mask selection and overlapping-word execution order are retained. Existing VM and compiler limits remain unchanged.

Root verification passes 900 core-static and 465 outer-static checks, followed by 411 PREP functional checks and 131 SOURCE functional checks. Both actual processes pass 25 independent lifecycle checks. All 35 critical and durable original files are preserved with exact metadata and complete pages. The three root-reader schema corrections are recorded with full forward and inverse revisions; the executed producer and its observations were unchanged.

The six source observation logs contain 6,444 reported rows and 86,493,592 bytes. Their metadata is verified; complete body archival and independent mathematical reanalysis remain open. Native qualification is the next boundary for this leaf. All 473 earlier tracked source paths are retained, bringing this tracked qualified set to 525; global Linux coverage and full-rewrite acceptance remain unchanged.

Evidence: [root result](validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-result.json), [complete row map](validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-row-map.json), [source original review](validation/native-linux-bitmap-replace-v1-20261223/source-r1/source/root-review.json), [root final](validation/native-linux-bitmap-replace-v1-20261223/source-r1/root-final.json).

## Checkpoint 207 — Arr64 original-log archival

The qualified Arr64 ordinary-native run now has a complete lossless archive of its original journal and observations: **105,021,888 original bytes**, stored as two gzip files totaling **1,507,830 bytes**. The dedicated isolated data-only job verified the complete decompressed byte identities, CRC values and all **44,544 journal rows / 22,272 observation rows**.

Root verification passed **18 archival checks and 25 process checks**. Both compressed bodies and all 14 original text records were read completely with stable before/after versions: **16 files, 38 fixed-version pages and 70 original file responses**. Actual Git create ACKs match the complete compressed bytes; a reversible archive of the complete original transport also passed full text Git readback. The text-only Git interface cannot directly return binary bodies, and its original error is retained with the evidence. The original start timeout and the successful reconciliation using the exact same request and idempotency key are preserved.

This commit adds archival data and evidence. All **473 tracked source paths** stay unchanged. Independent mathematical reanalysis of the raw rows remains pending; the archival job executes no project imports, compilers, decoders, subject calls or guests. Existing source-family, syscall, gate and full-Linux completion states remain unchanged.

Evidence: [root result](validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/root-result.json), [complete row map](validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/root-row-map.json), [journal gzip](validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/journal.jsonl.gz), [observations gzip](validation/native-linux-bitmap-arr64-v1-20261223/ordinary-r1/raw-archive-r1/observations.jsonl.gz).

## Checkpoint 206 — bitmap-cut adapter SOURCE16

The single-arena bitmap-cut adapter now passes all 16 source control tests over 58 exact inputs and four imported project modules. The change adds 11 adapter, fixture and test paths while retaining the previous 47 qualified inputs and all 462 previously tracked source paths. All 473 tracked source paths are checked in the resulting Git tree.

PREP and SOURCE each pass 109 root functional checks and 25 process checks. The complete 34 original files total 1,248,766 bytes; exact root-issued requests are retained separately. Controls cover genuine partial and exact overlap, original duplicate-case ordering, three raw 64-bit scalar carriers, packed source/destination offsets, 128 complete-arena literal cases, and unchanged memory for refused inputs.

The original SOURCE16 report records 36,352 synthetic, 1,024 golden, 80 refusal and 336 domain observations. Their four raw bodies total 38,192,036 bytes and still require full-body archival and independent mathematical reanalysis. This adapter run invokes no subject compiler, native subject call, guest or earlier SOURCE20 interpreter run. Ordinary native execution is the next qualification stage; shared/default runtime integration and whole Linux acceptance remain unfinished.

Evidence: [`root-final.json`](validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-final.json), [`root-result.json`](validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-result.json), and [`root-row-map.json`](validation/native-linux-bitmap-cut-v1-20261223/adapter-source-r1/root-row-map.json).

## Checkpoint 205: bitmap array64 ordinary native qualification

All four HIA bitmap array64 FROM/TO exports now pass their original ordinary PREP, BUILD, HOST and SAVED stages for 32-bit and 64-bit bitmap words. PREP measures 123 sources, 52 Python ASTs and nine qualified tools. BUILD produces 16,192 machine-text bytes and 1,312 ABI metadata bytes; maximum stack demand is 11,056 bytes within the unchanged 65,536-byte limit.

HOST completes 22,272 calls over 2,784 cases at offsets 0–7, with 5,568 calls per export and one sealed library load. Every call checks the complete independent source and destination allocations and guards. The single-state allocation span is 15,928,352 bytes; combined before/after images contain 31,856,704 bytes. SAVED rechecks all recorded calls with zero new compilation, decoding, subject loading or execution.

Root review verifies 448 functional checks, 100 process checks and 88 complete original file records totaling 2,633,251 bytes. All eight original binary objects and their actual Git acknowledgments are bound; four common gate objects reuse exact existing paths. The two original raw streams total 105,021,888 bytes with unchanged metadata after SAVED. Their full-body archive, independent newline counts and separate mathematical reanalysis remain pending.

Evidence: [root result](validation/native-linux-bitmap-arr64-v1-20261223/native-r1/root-result.json), [complete root row map](validation/native-linux-bitmap-arr64-v1-20261223/native-r1/root-row-map.json), and [four-stage handoff](validation/native-linux-bitmap-arr64-v1-20261223/native-r1/inventory/final.json). This checkpoint preserves all 462 tracked source paths and every whole-system gate, syscall, source-family and global completion status.

## Checkpoint 204: bitmap array32 ordinary native qualification

The four HIA bitmap array32 FROM/TO exports now pass their original ordinary PREP, BUILD, HOST and SAVED stages for 32-bit and 64-bit bitmap words. BUILD binds 16,192 machine-text bytes and 1,312 ABI metadata bytes. Maximum stack use is 11,056 bytes against the unchanged 65,536-byte limit.

HOST completed 22,272 calls over 2,784 cases at offsets 0–7, with 5,568 calls per export and one sealed library load. Each call checks the complete independent source and destination allocations, including guards. The validator reports 15,928,352 bytes counted once per complete allocation; the combined before/after images contain 31,856,704 bytes. SAVED rechecked every recorded call with no additional compilation, decoding, library load or subject execution.

Root review verifies 411 functional checks, 100 process checks and 88 complete original file records totaling 2,604,073 bytes. Eight original binary objects, their actual Git acknowledgments, complete capture projections and explicit body reuses are retained. Two raw streams totaling 105,016,544 bytes retain unchanged metadata after SAVED; full-body archival and independent newline enumeration remain pending. Existing receipt gaps are stated in the evidence inventory.

Evidence: [root result](validation/native-linux-bitmap-arr32-v1-20261223/native-r1/root-result.json), [complete row map](validation/native-linux-bitmap-arr32-v1-20261223/native-r1/root-row-map.json), and [four-phase inventory](validation/native-linux-bitmap-arr32-v1-20261223/native-r1/inventory/all-four-phases.json). All 462 source paths remain unchanged; this qualification advances the component evidence while whole Linux compatibility and shared runtime integration remain unfinished.

## Checkpoint 203: bitmap_cut source qualification

The HIA `bitmap_cut` implementation passes its original 20 source-control tests for 32-bit and 64-bit numeric word profiles. One captured mutable arena represents exact, partial and disjoint overlap; the implementation preserves Linux's keep-before-memmove order, padded-tail shift and final first-word merge.

The qualified input set contains 47 files and 1,679,423 bytes, adding 46 paths while retaining the existing compiler lock. The two HIA exports contain 74 blocks and 456 instructions. Actual execution records 6,418 calls and 6,412 returns; two checked-shift controls and four instruction-fuel controls account for the six nonreturns. The longest ordinary path uses 64,503 instructions and 5,509 blocks within the original 65,536/8,192 budgets.

Root review verifies 514 functional checks, 51 process checks and 35 complete original file records. Six raw streams totaling 40,010,747 bytes have original metadata pairs retained; complete body archival remains pending. The initial read-response gap from a tool runtime replacement and subsequent fresh captures are explicit. Ordinary native qualification is the next gate.

Evidence: [root result](validation/native-linux-bitmap-cut-v1-20261223/source-r1/root-result.json), [complete row map](validation/native-linux-bitmap-cut-v1-20261223/source-r1/root-row-map.json), and [component contract](docs/native-linux-bitmap-cut-v1.md).

## Checkpoint 202: predicates R2 ordinary native qualification

The HIA bitmap predicates now pass the ordinary native BUILD, HOST and SAVED stages after their recorded R2 source qualifications. Twelve exports cover empty, full, equal, intersects, subset and weight for 32-bit and 64-bit bitmap words on the x86-64 host. HOST completed 90,528 calls over 11,316 cases at offsets 0–7; SAVED checked all 90,528 recorded calls with no additional subject execution.

BUILD independently binds 44,410 machine-text bytes and 3,872 ABI metadata bytes across the original object, linked library and decoder records. Maximum stack use is 14,560 bytes against the unchanged 65,536-byte limit. The root review includes 447 functional and 98 process checks, 91 complete original file records totaling 3,969,497 bytes, and eight original binary objects.

The 228,032,512 bytes of HOST raw observations still await complete-body archive. Their original metadata and the on-host SAVED verification are retained separately. The original R1 BUILD failure remains recorded. This checkpoint changes no source code and preserves all 416 retained source paths. Full Linux compatibility and default-runtime replacement remain unfinished.

See the [root result](validation/native-linux-bitmap-predicates-v1-20261223/ordinary-native-r2/root-result.json), [exact row map](validation/native-linux-bitmap-predicates-v1-20261223/ordinary-native-r2/root-row-map.json) and [final review](validation/native-linux-bitmap-predicates-v1-20261223/ordinary-native-r2/root-final.json).

## Checkpoint 201: Arr64 adapter SOURCE16 qualified

The Arr64 conversion adapter passed all 16 source controls over 69 exact inputs and four imported modules. This adds 11 adapter files while retaining the 58 previously qualified component inputs. The final tree preserves 416 tracked source paths.

The root review checks 120 functional conditions and 25 process conditions against 18 complete original records totaling 630,774 bytes, including the issued request and all 13 durable process files. Four raw streams report 22,272 synthetic, 1,024 golden, 65 refusal, and 624 domain observations. Their 88,272,387 body bytes remain pending complete archival. The source phase performs no native/compiler/guest execution. Native qualification and complete Linux acceptance remain open.

See [validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-result.json](validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-result.json) and [validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-final.json](validation/native-linux-bitmap-arr64-v1-20261223/adapter-source-r1/root-final.json).

## Checkpoint 200: bitmap/arr32 adapter SOURCE16

The Arr32 conversion adapter passes its actual SOURCE16 run: **16 tests, zero failures/errors, 66 unchanged input identities and four imported modules**. Eleven new adapter, fixture, control and documentation files extend the 55 previously qualified source inputs. Root verifies 117 functional checks and 24 process checks, including the original request, complete output streams and all 13 process durable files.

The controls retain independent source and destination buffers, the complete raw-u64 count, both supplied extents and complete before/after allocations. They record 22,272 synthetic observations, 1,024 goldens, 65 refusal observations and 624 domain observations. The four raw JSONL files total 88,253,539 bytes; complete body archival remains pending. This source phase executes no compiler, native subject or guest. Ordinary native qualification follows as a separate campaign.

The publication preserves all 394 previously retained source paths and adds the eleven new paths to a 405-path retention check. The original source qualification, transport diagnostics and reset receipt gaps remain recorded. See [the result](validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-result.json), [the original source review](validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-source-review.json) and [the publication map](validation/native-linux-bitmap-arr32-v1-20261223/adapter-source-r1/root-row-map.json). Whole-system Linux acceptance statuses remain unchanged.

## Checkpoint 199: predicates R2 adapter SOURCE16

The predicates adapter now has an actual successful SOURCE16 run against the corrected SOURCE57 R2 inputs: **16 tests, zero failures/errors, 68 unchanged input identities and four imported modules**. The three published adapter changes preserve the original 16-parameter compiler limit and the 65 other source inputs. Root independently verifies 126 functional checks and 24 process checks, alongside the collector's 122 checks.

The complete original report, inner logs, inputs, issued/start record and all 13 process durable files are captured with reversible public projections. The run records 90,528 synthetic observations, 1,536 goldens, 104 refusals and 1,368 domain cases. The four raw JSONL bodies total 219,242,471 bytes and still require complete archival. This phase executes no compiler, native subject or guest; ordinary native R2 qualification is the next separate step. Original R1 failures and reset receipt gaps remain recorded.

See [the complete result](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r2/root-result.json) and [the exact publication map](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r2/root-row-map.json). Existing kernel family, syscall and acceptance-gate status values remain unchanged.

## Checkpoint 198: HIA bitmap/arr64 conversions pass SOURCE20

Four HIA exports now convert bitmap words to and from arrays of 64-bit elements
for both 32-bit and 64-bit bitmap profiles. All 20 source tests passed over the
frozen 58-file tuple. The suite recorded 2,784 corpus observations, 1,024 aligned
golden checks, 9,068 properties, 96 semantic mutants, 48 parser refusals and 244
admission refusals. Its 12,992 interpreter calls include 12 deliberate fuel/shift
interruptions; the remaining 12,980 returned normally.

The [actual source result](validation/native-linux-bitmap-arr64-v1-20261223/source-r2/root-result.json)
binds all exact inputs, 13 original PREP records and 12 original SOURCE records.
Root verifies 81 result checks and 24 SOURCE process checks. The maximum block
parameters remain 7 typed and 9 physical words, within the fixed compiler limit
of 16; the 65,536-instruction and 8,192-block VM budgets remain unchanged.
The six original JSONL streams total 54,202,898 bytes and await full archival.
Ordinary native qualification and whole-kernel completion remain open.

## Checkpoint 197: HIA bitmap/arr32 conversions pass SOURCE20

Four new HIA exports convert bitmap words to and from arrays of 32-bit elements,
with distinct input/output extents for 32-bit and 64-bit bitmap profiles. The
frozen 55-file source tuple passed all 20 tests with zero failures or errors.
The suite recorded 2,784 corpus observations, 1,024 aligned golden checks,
9,068 properties, 96 semantic mutants, 48 parser refusals and 244 admission
refusals. Its 12,992 interpreter calls include 12 deliberate fuel/shift
interruptions; the remaining 12,980 calls returned normally.

The [actual source result](validation/native-linux-bitmap-arr32-v1-20261223/source-r1/root-result.json)
binds the full source tuple, complete original PREP and SOURCE process records,
and the unchanged 65,536-instruction / 8,192-block budgets. Source documents
retain their original creation-time labels; this result records later execution.
The six original JSONL streams contain 55,043,079 bytes and await full archival.
Ordinary native qualification and whole-kernel completion remain open.

## Checkpoint 196: Predicates R2 original source evidence retained

The existing 20-test SOURCE20 pass now has labelled public PREP, source, input
and process evidence. Root verifies 200 data checks, all 57 executed source
bindings, 11 original Git create/full-GET pairs and 12 complete projection
reverses. All 1,698 original JSON-number lexemes in those reverses remain exact.
The [archive review](validation/native-linux-bitmap-predicates-v1-20261223/source-r2/collector-r1/root-review.json)
separates original root captures from the collector's partial archival work and
preserves the issued-record mode correction and interrupted read history.

No source or execution changes occur in this checkpoint. Complete original
process archival, all 166,314,652 original JSONL bytes, the fresh adapter16 and
ordinary native qualification remain pending. Kernel acceptance is unchanged.

## Checkpoint 195: Predicates fixed-arity repair passes fresh SOURCE20

The 32-bit and 64-bit population-count exports now rematerialize five constants
at their point of use. The source fits the existing compiler limits: at most
15 typed parameters and 16 physical words per block or edge. The other ten
predicate functions and all public signatures retain their exact bytes.

Fresh preparation and all 20 source controls pass on the new 57-file tuple.
The original 37,482 interpreter calls include 36 expected fuel/shift failures;
11,316 corpus rows, 1,536 literal goldens and 24,492 property rows retain their
full source scope. Maximum weight cost is 46,126 instructions and 4,103 blocks,
within the unchanged 65,536/8,192 budgets. Eight source paths change; 49 remain
unchanged. [Actual result and review scope](validation/native-linux-bitmap-predicates-v1-20261223/source-r2/root-result.json)
records the observed counters, exact input identities and pending archives.

The new 16-control adapter and ordinary native phases are pending. The original
R1 compiler return 2 remains preserved. Complete SOURCE process archival and
166,314,652 original JSONL bytes remain pending after a read-only transport
interruption. Frozen candidate documents retain their creation-time status;
the later actual execution is recorded in the linked result. Whole-kernel,
syscall, source-family, gate and default-runtime acceptance remain unchanged.

## Checkpoint 194: Four bounded HIA bitmap shift exports pass SOURCE20

The frozen 52-source shift implementation now has complete original PREP and SOURCE20 evidence. The four left/right 32/64-bit exports pass all 20 source-model and typed-interpreter methods, covering 6,752 corpus cases, 1,024 literal goldens, 10,456 property rows, 96 mutants, 48 parser refusals and 256 refusal observations. The executed sources total 1,027,832 bytes; 51 new source paths and one retained profile match the exact qualified inputs.

Left shift retains the full padded source word; right shift masks the original logical source tail. Both operations normalize count and shift to their low 32 bits, enforce 4,096-byte captured-buffer limits, handle a whole-word offset equal to the word extent by producing zero, and refuse offsets beyond the extent without writes. The wrapper's zero-size behavior and the upstream constant-expression case are documented explicitly.

Root verifies 39 complete original records, 25 durable process files, both actual starts, 48 process checks, 149 functional checks and every source binding. The original interpreter counters remain 18,348 calls and 18,336 returns, with twelve deliberate budget/checked-shift nonreturns. Six labelled public projections preserve all 2,782 retained original numeric tokens and three quoted withheld request tokens. Three small observation streams are completely archived (1,729,567 bytes); the remaining 83,437,806 bytes await archive. A large Git receipt read suffered two preserved transport failures; its three independently created and fully read parts reconstruct the exact original receipt.

Static inspection finds at most 15 physical block or jump parameters, within the current compiler limit of 16. Native compilation, native execution and default-runtime integration remain pending. Whole-kernel, syscall, source-family and platform acceptance states are unchanged. [Root result](validation/native-linux-bitmap-shift-v1-20261223/source-r1/root-final.json), [original review](validation/native-linux-bitmap-shift-v1-20261223/source-r1/root-original-review.json), [source qualification](validation/native-linux-bitmap-shift-v1-20261223/source-r1/README.md).

## Checkpoint 193: Bulk R2 HOST archive and mathematical verification

The existing Bulk R2 HOST observations now have a complete lossless archive and a passing independent integer verifier. The archive preserves 67,522,400 raw bytes as 930,983 compressed bytes across three actual binary Git objects. All 15 original compressed pages and the complete file hashes were verified; the producer also decompressed both files and matched the original bytes, hashes and row counts.

The verifier checked all 24,048 observations and 48,096 paired journal events across eight alignments, including 9,616 admitted outcomes and 14,432 refusals. Complete roots and guards account for 9,666,800 bytes per state, or 19,333,600 bytes across before and after. No new native execution was performed. Root checked 30 complete original records, both starts, 26 durables, 54 process conditions and 29 result conditions. The two report projections retain all 163 original numeric tokens.

Evidence: [root result](validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/root-final.json), [root original review](validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/root-original-review.json), [archive and reconstruction instructions](validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/host-followups-r1/README.md). The 165 parent source paths and all whole-kernel acceptance statuses are preserved.

## Checkpoint 192: bitmap complement SOURCE20

The bounded 32-bit and 64-bit bitmap-complement implementation now has 52 frozen inputs and 20 passing original source-control methods. It complements the entire rounded storage-word extent, including final-word padding, within 4,096-byte captured roots. The interpreter recorded 6,266 calls and 6,260 returns; the six nonreturns are the expected instruction-fuel, block-fuel and checked-shift refusals.

Root verification covers 39 complete original files (1,643,194 bytes / 57 pages), both original starts, 25 durable process files, 48 process checks, 149 functional checks and all 52 source identities. Six labelled public projections preserve 2,234 numeric tokens, with three withheld request tokens retained as strings. The three smaller original streams, 556,956 bytes and 178 rows, are published. The remaining 26,959,045 raw bytes still require complete body archival. Native machine execution and whole-kernel acceptance remain open.

Evidence: [root result](validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-final.json), [complete root review](validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-original-review.json), [exact publication map](validation/native-linux-bitmap-complement-v1-20261223/source-r1/root-row-map.json).

## Checkpoint 191: predicates HIA native-adapter source controls

The predicates adapter now has an actual PREP and SOURCE16 PASS over 68 frozen source files: 57 preserved files and 11 new files. All 16 tests passed, covering 90,528 synthetic observations, 1,536 fixed goldens, 104 refusals and 1,368 domain observations for 12 readonly exports. Root checked 37 complete original files, both original starts, 26 durable files, 48 process checks, 154 functional checks, and all 68 source identities.

The public report projections retain all 2,144 original numeric tokens with exact reversible string substitutions. The complete 150,733-byte refusal stream is published; three larger source streams totaling 219,091,738 bytes still require complete body archival. The existing external bundle write-response gap is retained. Ordinary native execution remains the next qualification stage. The shared runner and all global acceptance statuses are unchanged.

Evidence: [validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-final.json](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-final.json), [validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-original-review.json](validation/native-linux-bitmap-predicates-v1-20261223/adapter-source-r1/root-original-review.json).

## Bitmap bulk: six exports complete ordinary native qualification

The [ordinary native R2 evidence](validation/native-linux-bitmap-bulk-v1-20261223/ordinary-native-r2/root-final.json) qualifies zero, fill and copy in both 32-bit and 64-bit word profiles. **24,048 actual calls pass** across 3,006 cases and eight address alignments, followed by verification of every saved result with zero new calls. Full root and guard comparisons cover 9,666,800 bytes per recorded state.

Two HIA compiler outputs produce the same 14,160-byte object. The linked library and decoder retain all 11,182 original code bytes, and the 1,952 ABI bytes are unchanged. The tested closure contains 111 sources, 52 parsed Python files and nine qualified tool artifacts. The original runner reports a maximum stack requirement of 9,136 bytes within its 65,536-byte bound.

The earlier R1 preparation failed on two stale paths to the R3 adapter's report and inputs. Its failed process and original evidence remain preserved; R2 fixes those paths in a new frozen request. Full HOST-record archival and the additional arithmetic verifier are queued separately.

## Bitmap binary: complete HOST archive and independent arithmetic verification

The [HOST follow-up evidence](validation/native-linux-bitmap-binary-v1-20261223/ordinary-native-r1/host-followups-r1/root-final.json) preserves **251,441,408 original bytes** in eight lossless gzip parts totaling 3,140,223 bytes. Its independent whole-integer verifier checks all **37,120 recorded calls**, 74,240 journal events and 79,001,344 bytes of complete before/after roots and guards across eight alignments.

The root review binds two original process starts, all 26 durable process files, 49 original compressed-data pages and the unchanged 9,865-byte numerical report. The archive producer verifies complete decompression, byte hashes and row counts. The independent numerical pass makes no new native calls, compiler invocations or library loads. This closes the archive and additional mathematical verification follow-ups for the preceding binary campaign.

## Bitmap binary: eight exports qualified as native machine code

The [ordinary native campaign](validation/native-linux-bitmap-binary-v1-20261223/ordinary-native-r1/root-final.json) compiles the 32-bit and 64-bit AND, OR, XOR and ANDNOT implementations through two matching HIA compiler outputs. The linked ELF retains all 39,040 text bytes and 2,592 ABI bytes.

All **37,120 actual calls pass**, covering 4,640 cases across eight address alignments. Saved-result verification independently rechecks every recorded call with zero new native calls. The root review binds 91 complete original records, all four original process starts and eight actual binary artifact uploads. The 13,888-byte maximum stack figure is the runner's reported requirement within its fixed 65,536-byte bound.

The tested closure contains 112 sources, 52 parsed Python files and nine qualified tool artifacts. The private runner is retained as an evidence snapshot; the live shared runner remains at its original identity. Raw-record archival and the additional mathematical verifier are tracked as separate publications. Default-runtime integration, guest qualification and whole-kernel acceptance remain open.

## Bitmap predicates: twelve HIA exports and actual SOURCE20

The [bitmap predicate implementation](docs/native-linux-bitmap-predicates-v1.md) adds empty, full, equal, intersects, subset and weight for explicit 32-bit and 64-bit Linux word profiles. The 57-file tested tuple preserves readonly captures, overlapping readonly slices, low32 bit counts and full-u64 right offsets.

All **20 source tests pass**. The interpreter records 37,482 calls, 37,446 returns and zero stores; the 36 nonreturns are the expected instruction-fuel, block-fuel and checked-shift controls. The [publication record](validation/native-linux-bitmap-predicates-v1-20261223/root-final.json) binds every tested source byte, both original process starts and all 25 durable process files. Six complete report projections retain their original numeric tokens. Native adapter qualification and archival of the remaining 166,328,407 raw bytes are separate next steps.

## Bitmap bulk: six native-adapter exports and repaired source controls

The [bulk adapter](docs/native-linux-bitmap-bulk-native-adapter.md) adds the 32-bit and 64-bit zero, fill and copy exports to a private native-runner candidate. It preserves complete destination allocations and low32 count normalization while retaining the original u64 arguments. Zero/fill use output argument 0; copy uses output argument 1.

All **16 source-control tests pass**, covering 24,048 synthetic observations, 1,152 fixed goldens, 432 refusals and 976 JSON-domain controls. The 11 new source paths accompany the unchanged 39-file core. Two tests now read the actual flat Linux lock schema and its file-row fields. The [publication record](validation/native-linux-bitmap-bulk-v1-20261223/adapter-source-r3/root-final.json) retains both earlier failures and the successful R3 run. Ordinary native compilation and calls, raw-record archival and shared-runner integration remain the next acceptance steps.

## Bitmap range: complete records and independent mathematics

The [range native follow-up](validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/host-followups-r1/root-final.json) now preserves all **203,003,592 original bytes** in 11 gzip parts. The archive producer checks lossless decompression against both original stream hashes and all 391,200 rows. The [manifest](validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/host-followups-r1/archive-manifest.json) records the ordered part identities.

An independent whole-bitmap integer model checks all **130,400 original observations** and their 260,800 journal events, including the eight recorded alignments, unchanged arguments and case order, and 50,233,264 bytes of before/after roots and guards. The [original report](validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/host-followups-r1/independent-math-report.json) passes every check. These data-only followups add no native calls. Shared-runner integration, guest qualification and full Linux acceptance remain open.

## Bitmap binary: native adapter and source controls

The [binary bitmap adapter](docs/native-linux-bitmap-binary-native-adapter.md) covers the eight existing 32-bit and 64-bit HIA AND, OR, XOR and ANDNOT exports. It preserves packed readonly operands, the full u64 right-operand offset, low32 bit-count normalization and an independent output buffer. Eleven new source paths accompany the unchanged 40-file source qualification.

The actual 16-test campaign passed with zero errors and failures: **37,120 synthetic observations**, 1,536 fixed goldens, 70 refusal checks and 1,344 strict input-domain checks. Four functional modules and all 51 measured source paths match the frozen originals. The [publication record](validation/native-linux-bitmap-binary-v1-20261223/adapter-source-r1/root-final.json) includes original report projections, process bindings, source identities and the preparation recipe.

Ordinary native build, load and call qualification is the next acceptance step. Raw observation archival and shared-runner integration remain tracked separately; this source campaign performs zero native calls.

## Bitmap range: native build, calls and saved replay

The 32-bit and 64-bit HIA bitmap set/clear exports have completed the [ordinary native qualification](validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/root-final.json). The frozen private build contains 115 measured source files, 52 parsed Python files and nine qualified tools. Its four exports compile to a 15,648-byte object with 13,422 text bytes.

HOST completed **130,400 native calls** across 16,300 cases and eight byte alignments, with 32,600 calls per export. SAVED then checked all 130,400 original records without another compilation, decoder invocation, library load or subject call. The [root review](validation/native-linux-bitmap-range-v1-20261223/ordinary-native-r1/root-original-review.json) binds all 52 original process files and all 28 build artifacts; 11 binary artifact paths have actual Git create acknowledgements. Complete ELF, decoder and loaded-address checks are retained with the evidence.

The tested driver remains an isolated qualification build. Shared-driver integration, original HOST JSONL archival publication and the separately executed mathematical-verification evidence remain tracked work. The existing SOURCE16 start-response gap stays recorded; full Linux acceptance and whole-kernel completion remain open.

## Bitmap range: complete SOURCE16 raw records

The [four original SOURCE16 records](validation/native-linux-bitmap-range-native-adapter-20261223/source-r1/raw-gzip-r1/README.md) are now available as
lossless gzip files: **176,147,859 original bytes and 132,070 lines**, stored in
**2,270,977 compressed bytes**. They contain 130,400 synthetic observations,
1,024 literal goldens, 70 refusal controls and 576 strict domain controls.
The frozen archiver verified complete decompression, hashes and line counts;
all 38 compressed pages were collected and four binary Git objects were created.
The [root review](validation/native-linux-bitmap-range-native-adapter-20261223/source-r1/raw-gzip-r1/root-final-review.json) binds these files to the
published 54-input campaign and preserves its historical start-response gap.
The original HIA source and acceptance status remain unchanged.

## Linux find-bit: native execution and complete result verification

The [find-bit native campaign](validation/native-linux-find-bit-v1-20261223/ordinary-native-r2/README.md) completed 96,224 actual calls across four exports and eight offsets. An independent integer model verified every observation, both complete memory allocations and all 192,448 journal events. The original 143.5 MB of HOST records now has a complete lossless archive, accompanied by all 28 build artifacts. The retained historical HOST start-response gap is documented with the original authority and data that remain available. Default-runtime and whole-kernel acceptance are unchanged.

## Linux bitmap binary operations: eight HIA exports

The [bitmap binary source qualification](validation/native-linux-bitmap-binary-v1-20261223/source-r1/README.md) adds AND, OR, XOR and ANDNOT for both 32-bit and 64-bit word-value profiles. All 20 source controls passed across 40 unchanged inputs, with 15,416 typed-interpreter calls and 15,400 returns; the 16 nonreturns are explicit fuel and byte-boundary controls. The paired six-word ABI retains distinct logical-tail and return semantics. Both original process starts and full reports are retained. Complete raw archival transfer and ordinary native execution remain the next qualification steps.

## Linux bitmap range: native adapter source controls

The [range adapter qualification](validation/native-linux-bitmap-range-native-adapter-20261223/source-r1/README.md) publishes 11 new files after all 16 actual data/ABI controls passed across 54 unchanged inputs. Four modules retained 130,400 synthetic observations, 1,024 goldens, 70 refusals and 576 domain rows. Root checked the complete original report and 13 process durable files; the independent source review completed 593 static comparisons. The original start-response retention gap and pending 176,147,859-byte raw archive are recorded explicitly. Ordinary native compilation, execution and saved-result qualification remain open; whole-system and inventory states are unchanged.

## Linux mktime64: ordinary native qualification

The [calendar helper qualification](validation/native-linux-calendar64-values-v1-20261223/ordinary-native-r1/README.md) completes BUILD, HOST and SAVED for `native_linux_mktime64_v1` across 83 unchanged inputs. All 429 native scalar outputs and 858 call events were independently checked, including unsigned-32 intermediate overflow, high raw argument words, and 59 negative time values. Complete original observation and journal data are retained. Two identical compiled objects, one six-word ABI export and a 13,456-byte stack requirement satisfy the existing standalone bounds; shared runtime integration and whole-Linux acceptance remain open.

## Linux bitmap bulk: six HIA exports and SOURCE20 qualification

The [bitmap bulk source increment](validation/native-linux-bitmap-bulk-v1-20261223/source-r2/README.md) implements zero, fill and copy for explicit 32/64-bit word profiles. All 20 actual source controls passed across the unchanged 39 tested inputs, with 3,006 corpus rows, 1,152 golden observations and 12,724 property observations. The six short-fuel controls explain the 16,976 calls versus 16,970 returns. All 38 new source paths are published; the [complete raw-data archive](validation/native-linux-bitmap-bulk-v1-20261223/source-r2/raw-archive-r1/README.md) retains all 37,980,833 original bytes and 17,176 rows in six deterministic gzip files. Ordinary native qualification remains the next boundary.

## time64 arithmetic: ordinary native qualification

Normalization, addition and subtraction passed BUILD, HOST and SAVED with 4,830 actual native calls and complete original observation and journal archives. Root independently checked every signed result, expected refusal, root buffer and guard, plus all 9,660 call events. The [qualification record](validation/native-linux-time64-arithmetic-v1-20261223/ordinary-native-r1/README.md) binds the unchanged 83 source inputs, three ABI exports and original stack budget. Guest and default runtime integration remain open.

## Find-bit native adapter source qualification

The [captured-view adapter](validation/native-linux-find-bit-native-adapter-20261223/README.md) passed all
**16 data and ABI controls** across 52 unchanged inputs. It preserves full-u64
size/offset carriers, four exports and a six-word ABI with a separately owned
result buffer. The 96,224 observations in this campaign are synthetic adapter
records; ordinary native execution is the next qualification stage. Root's
complete original-record review and the pending large-stream archive are
recorded alongside the exact tested source files.

## Linux bitmap range source qualification

The [bitmap range campaign](validation/native-linux-bitmap-range-v1-20261223/source-r2/README.md) passed all **20 source controls** across 43 unchanged inputs. Four HIA exports implement bounded `bitmap_set` and `bitmap_clear` for 32-bit and 64-bit unsigned-long profiles. Both profiles normalize `start` and `count` as unsigned-int values; full-word capture and wide interval bounds are checked before any write. The actual campaign records **30,896 interpreter calls**, 16,300 corpus observations, 1,024 literal observations, 13,440 property observations and 60 distinguished semantic mutants. Four deliberate short-fuel controls and four checked-shift controls account for the eight calls without a return.

The [root review](validation/native-linux-bitmap-range-v1-20261223/source-r2/root-final-review.json) binds the original process, the exact source identities and all 22 retained original files. Three small JSONL streams are archived in full; the remaining three streams total 84,116,079 bytes and await separate lossless archiving. Native compilation, loading, calls and shared runtime integration remain the next qualification stages. Whole-system coverage states remain unchanged.

## Linux find-bit source qualification

The [find-bit source campaign](validation/native-linux-find-bit-v1-20261223/source-r1/README.md) passed all 20 controls across 41 unchanged inputs. Four HIA exports implement bounded next-set-bit and next-zero-bit searches for 32-bit and 64-bit value profiles. The campaign records 23,392 interpreter calls, 42 distinguished semantic mutations and complete rejection checks. The [completed lossless archive](validation/native-linux-find-bit-v1-20261223/source-raw-xz-r1/README.md) preserves all six original observation streams: 61,206,379 bytes and 23,606 records in six verified XZ objects. Native object and shared runtime qualification remain the next steps.

## Reciprocal-scale source and ordinary native qualification

The [reciprocal-scale adapter](validation/native-linux-reciprocal-scale-native-adapter-20261223/source-r1/README.md) passed all 16 controls across 38 unchanged inputs. Its subsequent [ordinary native campaign](validation/native-linux-reciprocal-scale-v1-20261223/ordinary-native-r1/README.md) now passes PREP, BUILD, HOST and SAVED: two identical objects, all **8,097 native results**, and saved verification with no new machine calls. Root recomputed every result with exact integer arithmetic and checked all 16,194 journal events. Both complete original raw streams, totaling 3,909,583 bytes, are archived. The current shared runner and all 153 existing input bindings remain unchanged; default integration and whole-system obligations remain open.

## Shared HIA component source integration

The [shared27 integration](validation/native-linux-hweight-kstrtobool-shared27-v1-20261223/source-r7/README.md) adds Hamming-weight and boolean-conversion components to the shared runner and build configuration. All 280 source controls passed against 528 unchanged inputs, including 24 current integration controls and 89 strict JSON refusal cases. The commit installs 18 source and fixture paths while preserving 36 machine functions and the guarded-buffer implementation. Complete shared native compilation and execution remain the next qualification steps.

## Linux LCM native qualification

The [LCM native campaign](validation/native-linux-lcm-v1-20261223/ordinary-native-r1/README.md) passed 29,760 native calls across four exports, followed by 29,760 saved-result rechecks. Its 28 build artifacts include 9,539 bytes of native text; the complete 12,677,314-byte host record is preserved in verified XZ archives. The [root publication review](validation/native-linux-lcm-v1-20261223/ordinary-native-r1/root-final-review.json) records 1,150 checks of the original artifacts, public projections and private original retention. This completes the isolated LCM native qualification; shared runtime integration remains a separate acceptance step.

## Linux reciprocal_scale source component

The [reciprocal_scale HIA component](docs/native-linux-reciprocal-scale-v1.md)
implements the pinned Linux unsigned scaling operation with two raw u64
carriers normalized to their low 32 bits. Its [completed source campaign](validation/native-linux-reciprocal-scale-v1-20261223/source-r1/README.md)
passed all 20 controls, covering 8,097 corpus rows, 64 independent literal
answers, 25 detected numeric mutants and 32 parser refusals. The complete
26-file source tuple remained unchanged. Native object and runtime
qualification are the next stages for this component.

## Linux time64 supplied-value operations — 2026-12-22

The [HIA time64 value component](docs/native-linux-time64-values-v1.md)
implements signed nanosecond splitting, canonical timespec-to-nanosecond
conversion with the pinned Linux saturation rule, three validation modes,
comparison, and safe nonnegative addition. Its five ordinary exports use
explicit buffer views and full-width status words.

| Qualification | Recorded result |
| --- | --- |
| [Source and independent model entry](validation/linux-time64-values-v1-source-entry-20261222/r2/summary.json) | Seven source controls, 2,218 source vectors and nine detected IR mutants; ten independent model tests covering the same 2,218 case IDs |
| [Fresh object and independent saved stack audit](validation/native-linux-time64-values-v1-20261222/objects-r1/summary.json) | Two identical subject compilations, one unchanged Core gate compilation and gate call, five ABI records, and zero imports or relocations |
| [Complete export stack bounds](docs/native-linux-time64-values-v1-objects.md) | All five exports pass the original 65,536-byte policy; the largest requirement is 14,176 bytes |

The staged checks copy only the explicitly pinned source or model inputs.
The fresh object build and saved stack audit preserve complete compiler and
decoder streams, all 57 frozen source files, nine qualified-tool files and
116 graph files. These two stages load and call no time64 subject library.

The current [coverage ledger](compatibility/coverage.json) records
`kernel/time` as partially implemented for this supplied-value component.
It contains **17 whole-system gates (13 in progress, four not implemented),
422 syscall rows (41 in progress, 381 not implemented), and 659 source
families (four in progress, 655 not implemented)**. Clock hardware,
timekeeping, timer delivery and the clock syscalls remain open. Full Linux
acceptance remains HOLD and both completion flags remain false. Historical
sections below retain the counts of their named source checkpoints.

## Typed ext2 openat: source, models and ordinary graph — 2026-12-22

The versioned [typed ext2 openat component](docs/native-ext2-typed-openat-v1.md)
resolves an already captured, read-only 4,096-byte pathname against an immutable
ext2 image. Its three ordinary buffer roots are image, exclusive
1,336,192-byte context, and captured pathname. It preserves every byte of the
128-byte request, including the opaque original pathname pointer; it performs
no user-pointer access.

The bounded profile accepts read-only opens with optional O_DIRECTORY and
O_CLOEXEC. Absolute paths and AT_FDCWD start at fixed mountless inode 2; relative
directory FDs use the admitted typed inode and size. Names remain raw bytes,
with first-NUL termination and a 255-byte component bound. A dot component
means the current directory, root dot-dot stays at root, and non-root parent
traversal remains unsupported. Permission checks, mounts, symlink following,
creating/writing opens and a process cwd lifecycle remain open.

| Evidence stage | Recorded result | Execution scope |
| --- | --- | --- |
| [Source derivation and controls](validation/native-ext2-typed-openat-v1-20261222/source-r1/summary.json) | 11 controls; 14 actual project reads; full helper and adapter inverses | Python source/IR controls with explicit helper models; no HIA machine execution |
| [Independent pathname/owner models](validation/native-ext2-typed-openat-v1-20261222/models-r1/summary.json) | 14 tests; 225 goldens, comprising 103 positives and 122 negatives | Independent logical-tree and complete-buffer models; no native openat calls |
| [Builder source preflight](validation/native-ext2-typed-openat-v1-enumeration-20261222/builder-source-r1/summary.json) | 370 declared inputs and 370 actual reads; 173 loaded project modules | 381 physical source files and 43 original qualification files are separate inventories |
| [Build-entry dry runs](validation/native-ext2-typed-openat-v1-20261222/build-entry-r1/summary.json) | Five successful fragment-only make -n commands, including paths with spaces | Zero recipes; the full Makefile was not parsed; the initial wrapper NameError is preserved |
| [Fresh ordinary graph](validation/native-ext2-typed-openat-v1-enumeration-20261222/objects-r1/summary.json) | 17 HIA compiler processes and one ordinary gate; eight objects and all 12 export stacks | Compile/link/standalone-stack qualification; zero behavioral subject calls |
| [Independent saved graph audit](validation/native-ext2-typed-openat-v1-enumeration-20261222/saved-audit-r1/summary.json) | 370 actual source reads; 172 loaded project modules; 435 graph files; all 43 qualification files and 12 stacks | One read-only decoder with complete raw input/output; zero new compiler, gate, load or subject execution |

The fresh graph has 20 ABI records, eight relocations, 12 exports and 6,656
metadata bytes. It retains 435 graph files, the complete 381-file physical
source inventory and 43 original qualification files; its declared source
closure has 370 inputs. All 12 complete export stack analyses pass the unchanged
policy `3 * (complete_body_bound + 8) + 4096 <= 65536`. The maximum requirement
is 65,104 bytes, and the openat export requires 59,824 bytes. These are
standalone bounds; no resident or whole-kernel stack fit is claimed. The fresh
run records two decoder events without complete original decoder streams;
that original limitation remains recorded.

The [independent saved graph audit](validation/native-ext2-typed-openat-v1-enumeration-20261222/saved-audit-r1/summary.json)
rechecks 370 declared and actually read sources, 435 graph files and all 43
qualification files, and recomputes all 12 export stacks. It observes 172 loaded
project modules, separately from the preflight's 173. Its one read-only objdump
process preserves the complete 470,642-byte input, 6,350,648-byte stdout and
empty stderr. It runs zero new HIA compilers, gates, library loads, behavioral
subject calls or guests.

Preparation and regular-open refusals preserve every root. A normal
directory-adapter refusal may change only the eight-byte query at
context[23328:23336]; the rest of the context, the entire request, image and
captured pathname remain unchanged. This boundary assumes immutable input,
exclusive resident buffers and no synchronous memory fault. It does not
establish physical fault rollback.

The [explicit build guide](docs/native-ext2-typed-openat-v1-build.md) keeps
source/model checks, restoration of original qualified tools, a fresh ordinary
graph and saved graph verification separate. This typed ext2 entry has no
native behavior campaign and is not connected to the default syscall 257
route. The existing RAM-path openat implementation and the prior routed
read/pread64 campaign retain their own evidence. Full Linux acceptance remains
HOLD; none of the syscall, source-family or whole-target gate statuses changes.

## Typed regular descriptors and ext2 reads — 2026-12-22

The ordinary HIA descriptor work now covers typed regular-file metadata,
shared-offset seek, a direct ext2 read/pread64 provider, and a read/pread64
dispatcher with its own revised graph, native campaign and saved verification. Each row below
has its own frozen source and execution scope.

| Component | Completed qualification | Current boundary |
| --- | --- | --- |
| Regular and directory fstat with enumeration | [740 actual host calls](validation/native-ext2-regular-fd-stat-owner-stack-enumeration-v1-20261222/host-r1/README.md), 13 continuous allocation histories, and saved replay | Exclusive ordinary buffers; scripted copy completion |
| Regular lseek with enumeration | [Capacity-corrected six-object graph](validation/native-ext2-regular-fd-seek-owner-v1-20261222/objects-r2/README.md), all ten export stacks, 59,730 arithmetic source vectors, and [932 actual host calls with saved replay](validation/native-ext2-regular-fd-seek-owner-v1-enumeration-20261222/host-r1/README.md) | Exclusive ordinary buffers; 15 continuous allocation histories |
| Direct ext2 read and pread64 | [Fresh seven-object graph and eleven export stacks](validation/native-ext2-regular-read-owner-v1-20261222/objects-r1/README.md), [1,669 actual host calls and saved replay](validation/native-ext2-regular-read-owner-v1-enumeration-20261222/host-r1/README.md) | Standalone export; 17 continuous allocation histories |
| Descriptor read/pread dispatch | [128-function revised owner](docs/native-ext2-regular-fd-read-dispatch-v1.md), [fresh seven-object graph and all eleven stacks](validation/native-ext2-regular-fd-read-dispatch-v1-20261222/objects-r2/README.md), and [1,804 actual host calls with saved replay](validation/native-ext2-regular-fd-read-dispatch-v1-enumeration-20261222/host-r1/README.md) | 1,468 dispatcher calls; 17 continuous histories; 135 additional error-routing vectors |

The regular-fstat graph uses six objects, 16 ABI records, six declared
relocations, and ten exports. Its maximum standalone stack requirement is
64,816 bytes under the unchanged 65,536-byte policy. Its 740 actual calls retain
all 509 directory regressions, add 189 regular goldens and 42 regular lifecycle
steps, and compare the complete image, context, system workspace, output and
guards. Saved replay makes zero new subject calls or library loads.

The seek revision preserves the ordinary 128-function compiler limit. The
first 129-function source and its actual compile refusal remain preserved.
The corrected graph's maximum is 65,200 bytes, leaving 336 bytes under the same
stack policy. The [independent saved graph audit](validation/native-ext2-regular-fd-seek-owner-v1-20261222/saved-audit-r2/README.md)
checks all 336 source inputs, 389 graph files and 43 qualified tool files.
The 932-case matrix includes 15 retained histories, 491 retained calls and
441 isolated fixtures; its original 21 observer controls remain, with six
additional seek controls. Both native and saved modes bind 341 actual project
inputs; saved replay makes zero new calls or library loads.

The new read provider preflights every clamped direct or indirect block before
publishing output. Successful read advances the shared cursor exactly once;
pread64 preserves the complete context. Independent logical byte fixtures
cover three block geometries, all pointer-tree levels, sparse subtrees,
cross-block failures, signed-position arithmetic and generation exhaustion.

The standalone read campaign retains all 932 prior regressions and adds
689 read/pread goldens plus 48 continuous lifecycle steps. It makes 712 actual
calls to the read entry, including 23 in the two new flows; their other 25 steps
actually call the original owner setup entries. All 17 flows preserve their
four allocations through 539 calls. Native and saved modes each bind 351
actual source inputs; saved replay rechecks every original return with zero
new subject calls or library loads.

The routed owner preserves 126 other complete predecessor functions. Its
versioned dispatcher and number selector retain exact source inverses. The original source/model suite
and the revised source audit retain complete inverse transformations. The R2
revision removes 14 redundant SSA values, one block parameter and one basic
block from a proven reachable error branch; the fixed 128-function compiler
capacity and all verification functions remain unchanged.

The first routed graph remains [a preserved stack refusal](validation/native-ext2-regular-fd-read-dispatch-v1-20261222/objects-r1-refused/README.md):
replay required 65,824 bytes. The revised graph was compiled and admitted
afresh: seven objects, 18 ABI records, seven relocations, 11 exports and
5,984 metadata bytes. All 11 complete export graphs pass the original
`3 * (body_bound + 8) + 4096 <= 65536` policy. Replay requires 65,104 bytes,
probe 64,816, dispatcher 59,728 and the retained read provider 46,864.
The [independent saved graph audit](validation/native-ext2-regular-fd-read-dispatch-v1-20261222/saved-audit-r2/README.md)
rechecks 360 source inputs, 419 graph files and all 43 original qualified
tool files, with complete new decoder input/output preservation.

The new native matrix retains the original 1,669 routed cases and adds 135
error-routing cases across three owner kinds, three descriptor values, three
full-width syscall-number forms and five non-read operations. All 17 histories
retain their four allocations through 539 calls; the other 1,265 cases use
independently established isolated states. The 47 observer controls include
the original 44 controls and three checks for the compacted directory error
branch. Native and saved modes each bind 366 actual source inputs.
The saved verifier rechecks all 1,804 original returns with zero new subject
calls or library loads.

Read/pread operations enter through the dispatcher in this campaign; the
standalone read export remains an internal graph provider. The two new read
histories retain 23 read/pread steps and 25 actual owner setup steps. INIT
permits no caller patch; read/pread permits only context[0:8] and [24:56],
while old setup permits only [0:8] and [24:48]. Seven source-level expectation
changes remain explicit, including the five named changes in this host
matrix; their refusals preserve every complete root.

[Explicit build and replay instructions](docs/native-ext2-regular-fd-read-dispatch-v1-build.md)
cover source checks, restoration of original tools, graph compilation, native
observations and saved verification through five independent Make targets.

Default descriptor/image lifetime, real usercopy, resident whole-image stack
placement, concurrent ownership and full Linux semantics remain open.
Coverage remains IN_PROGRESS and full Linux acceptance remains HOLD.

## Owned directory copyout execution — 2026-12-22

The [HIA copyout coordinator](docs/native-ext2-dir-owned-copyout.md) now composes
raw-frame capture, retained directory probe, ordered field stores, completed-record
replay and final cursor publication. Its User-view object has two byte-identical
real compilations and complete saved artifact verification. The
[compilation evidence](validation/native-ext2-dir-owned-copyout-20261222/compile-candidate/README.md)
preserves original streams, source inputs and separate static-link reviews.

The [independent model](validation/native-ext2-dir-owned-copyout-20261222/independent-model/README.md)
passes 19 fixture families, 36 raw-frame transactions, 13 explicitly injected
model controls and 19 protocol checks. These model counts contain zero native
calls and zero guest boots. Main Make targets expose source checking, the model,
compilation and saved readback; the directory CI workflow runs the source/model
stages.

The [normal device execution](docs/native-ext2-dir-copyout-functional.md) now
passes the current R4 six-case PC/Q35 matrix: 12 actual boots, 38 raw-frame
transactions, 194 native returns and 73,748 physical sector reads. The twelve
unchanged HIA objects execute retained cursors, shared dup state, high32 input
words, fully mapped page crossing and the complete 81-record real root. Full
roots, loaded native text, page tables and immutable images are checked.
Root and independent saved readback pass without new execution. The original
R2 reader's 11 modified-report controls remain separately preserved. The original
one-boot GDT accessed-bit failure is retained
separately from the corrected matrix. CPL3 routing, physical workspace lifetime
and default syscall 217 integration remain open; runtime101 remains selected.
R4 freezes all 223 current source inputs, including the case-aware owner helper,
and uses six separately executed full stack proofs with unchanged analyzer and
margin policy. Its [complete current evidence](validation/native-ext2-dir-copyout-functional-20261222/current-integration-r4/README.md)
preserves the new matrix and both saved readers. R2 retains its original
222-input identity. The interrupted R3 lost its unsealed raw records during
executor replacement and contributes no replayable qualification.

## Bounded directory count device execution — 2026-12-22

The [published HIA count-budget perimeter](docs/native-ext2-dir-count-budget-guest.md)
now runs in the complete twelve-object device graph. Its eight fixed families
pass on both PC and Q35: **16 boots, 72 requests, 310 actual native returns and
90,140 physical sector reads**. Counts 4097, 65536 and INT_MAX, signed-negative
and high32 words, FD/type error ordering, a retained dup cursor, mapped page
crossing and the complete 81-record real directory are observed byte for byte.
Original raw/saved RDX64 remains intact while the internal bounded request is
bound independently.

The graph made 24 fresh HIA compilations; guest admission adds one Core compile
and one gate call. All 229 source inputs and eight new complete stack proofs
are bound. Both saved readers pass with zero new execution. The original
analyzer and margin policy require 99,952 bytes per linked case. The main Make
and CI paths now run this graph and complete sixteen-guest matrix. The source,
model, ordinary gate, physical device returns and saved readbacks retain their
separate counts. The remaining whole-call integration must preserve one public
request and cross-batch `d_off` ordering across the internal 4,096-byte/64-record
boundaries; actual CPL3 routing and exclusive physical lifetime remain separate.

## Cross-batch directory predecessor planning — 2026-12-22

The additive [ordinary HIA field planner v2](docs/native-ext2-dir-owned-field-plan-v2.md)
now admits the previous batch's final record with checked nonwrapping adjacency.
Its `DIRFLD02` response gives an absolute predecessor address and preserves the
original six-field write order. Initial mode produces the same descriptor bytes
as v1; the three original helper bodies remain byte-identical. Every refusal
preserves all roots and request bytes.

The [complete native evidence](validation/native-ext2-dir-owned-field-plan-v2-20261222/README.md)
records **136 actual subject returns**: 128 focused calls and eight retained
continuation calls. The 65- and 129-record histories consume prior actual native
outputs across one and two 64-slot boundaries. Two subject compilations produce
the same 22,232-byte object; one unchanged Core compile and gate call admit its
single ABI record with no imports or external relocations. Complete mapping
comparison covers 37,613,568 bytes. All 61 inputs, 35,026 separate model checks,
1,170 independent review comparisons, and both saved-only PASS results are
retained in the lossless capsule. User stores, final `d_off` patching, aggregate
whole-call publication, and default-runtime adoption remain caller work.

## Native 327-page directory workspace retirement — 2026-12-22

The [complete retirement graph](docs/native-directory-workspace327-retirement-qualification.md)
now qualifies the published HIA retirement contract with seven complete objects,
fourteen exports and all original providers. The corrected R3 generation freezes
265 source inputs and completes 47 actual compiler processes, seven positive
admission calls and 48 actual native returns: forty checks, four prepares and
four validations. Prepared proposals are consumed on the same retained roots;
complete buffers, canaries, dormant records and releases are observed.

The unchanged full-export stack rule requires at most 63,808 of 65,536 bytes.
Both original and independent saved verification recompute all 48 observations
without loading the subject library or adding executions. Four omitted inherited
dependencies were found and captured before this fresh run. The failed R1 seal
interop attempt and successful but incomplete-closure R2 remain separate original
evidence. This validates the ordinary table-data graph; live alias retirement,
guarded CR3 activation and an exclusive physical lease are the next boundary.

## Native selected-task callback completion — 2026-12-22

The [V5 callback-return guest](docs/native-tls-taskpair-callback-return-v5-guest-20261222.md)
at [b7014a85](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b7014a859dc45d3c5822537d3620dcfc41a340fa)
connects the original HIA callback observer and the
[selected pending-syscall RETURN owner](src/default_task_callback_tls_v4.hepta)
to actual CPL3 SYSCALL entries. Its eight normal PC/Q35 boots execute **128
callback observations and 120 accepted selected-task completions**, with
76 hardware IRQs and 68 retained-current returns. Six separate control boots
each obtain one full-width `-5` refusal for duplicate completion, initial entry
or ordinary completion attempted from an IRQ; they receive zero positive credit.

The parent's real `wait4` remains pending at phase 12 with eight observed and
seven completed syscalls; the child completes eight. Initial child launch and
PIT return retain their original gates. Every IRQ preserves both complete
runtime roots and captured slots. The counter-wrap case checks the same
pending-count relation modulo 64 bits. All fourteen complete captures, 355
frozen source inputs and 24 native objects are bound; independent review checks
both ELF forms of all seven images. The
[complete evidence package](validation/tls-taskpair-callback-return-v5-guest-20261222/README.md)
retains all raw payloads and saved reviews, which add no guest execution.

The [ordinary callback coordinator](docs/native-default-task-callback-tls-v4.md)
also retains 4,941 native calls over supplied receipts and runtime roots. Its
post-bridge COMPLETE export still needs an integration correction:
[NONBLOCK_END](src/disk_init_nonblock.hepta) returns the actual bridge value on
success, **0 for ordinary delegation and 16 for exit cleanup**, while V4
COMPLETE accepts only zero from that provider. An additive COMPLETE-only V5
correction is undergoing qualification. This does not change the qualified V4
RETURN export or the published callback-return guest.

Production still selects runtime101. Physical task leases, the complete real
syscall bridge, actual FD cleanup, wait completion/wake/reap and default image
adoption remain open. The scheduler/process gate is **IN_PROGRESS** with scoped
evidence; all complete-Linux gates remain pending and full acceptance is **HOLD**.

## Native PIT preemption and blocked-parent continuation — 2026-12-22

The selected-frame IRQ terminal now connects the ordinary HIA task authority to
actual CPL3 timer interrupts. The retained-pair TLS path restores the selected
FS/GS state, changes CR3, admits the resulting active state, and returns the
selected complete frame. A separate real `wait4(-1, status, 0, NULL)` guest
blocks the parent and verifies that later IRQs continue the child without
starting a TLS or address-space transfer.

| Complete PC/Q35 campaign | Normal boots | Deliberate control boots | Normal hardware IRQs | Qualified normal behavior |
| --- | ---: | ---: | ---: | --- |
| [Default-frame PIT](docs/native-default-task-pit-guest.md) | 10 | 4 | 94 | 84 task transfers, including flags and stack-boundary cases |
| [Nonzero-TLS PIT](docs/native-tls-taskpair-pit-v3-guest-20261222.md) | 8 | 6 | 76 | 68 task transfers; 128 completed user syscalls across the normal boots |
| [Pending wait4 and retained child](docs/native-tls-taskpair-pit-wait-v4-guest-20261222.md) | 8 | 4 | 76 | 68 returns to the running child; the parent stays blocked |

These are 40 completed formal guest executions with separate positive and
control accounting. Controls cover wrong interrupt transport, omitted CR3
switch, omitted activation, wrong returned frame, omitted scheduling and an
unnecessary pending transfer. Their IRQs do not increase the normal-behavior
totals. Debugging preflights and saved replays are retained separately.

Each TLS image binds 21 complete native objects, the original 11-object typed
graph with 57 ABI records and 21 calls, both ELF forms, all allocated fixture
bytes and all three measured entry stacks. The saved qualification also derives
the expected typed-role order and ten raw terminals directly from the qualified
producer reports. Full raw/selected frames, protected root allocations, both
private user-data/stack pages, all four TLS pages, page tables and actual CPU
interrupt traces are compared. The existing stack capacities are unchanged.

The [IRQ compiler](docs/native-irq-switch.md),
[TLS transfer](docs/native-tls-taskpair-transfer-pit-v3.md) and
[TLS task authority](docs/native-default-task-tls-authority-pit-v3.md) have
separate native/host qualification; the
[producer recovery capsule](docs/native-tls-pit-producer-recovery-20261222.md)
preserves the exact original compiler and provider chain. Reproducible Make
targets and complete saved evidence accompany each component and guest.

Default routing still selects runtime101. Physical workspace activation and
task leases, the complete default syscall bridge, task exit/resource cleanup,
fork/clone, SMP and full Linux acceptance remain separate integration work.

## Native directory FD/OFD device guest — 2026-12-22

The [six-object device guest](docs/native-ext2-dir-fd-owner-guest.md) now
reads an immutable ext2 image through the native virtio snapshot and executes
the unchanged directory owner on a retained canonical FD/OFD graph. It covers
shared dup/dup2/dup3 cursors, independent open, replacement, final close, row
reuse, generation advancement and repeated EOF.

The [current complete evidence](validation/native-ext2-dir-fd-owner-guest-20261222/current-closure-r4/README.md)
qualifies four PC/Q35 boots, 160 owner calls and 40,964 actual sector reads
against the real 81-record root and a separate tombstone image. All four full
traces, complete contexts, outputs and loaded text pass independent checks.
Saved verification adds one native prelink gate call and no guest execution;
the independent integration replay passes the same checks. This fixture
qualifies resident directory lifecycle composition; default routing still
selects runtime101 while owned usercopy and raw syscall integration proceed.

## Native directory field scheduling — 2026-12-22

The [ordinary HIA field planner](docs/native-ext2-dir-owned-field-plan.md)
now validates a complete provisional directory batch and emits the six ordered
write descriptors for one record: previous `d_off`, inode, record length, type,
name terminator and name body. It excludes padding and checks both retained
snapshot and stage bytes before publishing the plan.

The [current native qualification](validation/native-ext2-dir-owned-field-plan-20261222/README.md)
executes 929 production calls and detects one separately compiled omitted-NUL
control. Five actual compilations and two native gate calls bind the exact
objects; complete mapping comparisons cover 258,764,800 bytes. The current
54-source campaign and two independent saved readbacks pass without weakening
the source checks. The new owned-copyout coordinator implements the source
composition with the enumeration transaction below. The complete
[normal guest matrix](docs/native-ext2-dir-copyout-functional.md) qualifies its
actual user stores and final cursor publication under stable owned mappings.

## Native directory enumeration transaction — 2026-12-22

The [HIA probe/replay transaction](docs/native-ext2-dir-owned-enumeration.md)
now retains provisional directory records, restores all 18,560 authoritative
owner bytes before copying, and commits the completed-record prefix through the
unchanged directory owner. Nonpositive results retain the actual filesystem
cursor, including advancement over deleted entries and EOF.

The [complete execution record](validation/native-ext2-dir-owned-enumeration-20261222/README.md)
qualifies 108 transaction entries and 105 original-owner setup entries across
34 retained scenarios, including 53 preserving protocol controls. The final
six-object graph has 15 ABI records and six relocations. Saved replay rechecks
all 213 entries, 310,782,336 owner/system bytes and 2,208,384 canary bytes without
new native execution. Two actual snapshot-binding failures are retained with
their fixes and complete successful rerun. The owned-copyout implementation adds
ordered usercopy and final user `d_off` publication, with execution qualification,
physical workspace integration and default syscall 217 still pending;
production still selects runtime101.

## Native syscall32 task-pair qualification — 2026-12-22

The [syscall32 HIA authority](docs/native-task-pair-syscall32.md) now dispatches
the low 32 bits of RAX while retaining the complete captured register frame.
Its [native campaign](validation/task-pair-syscall32-native-20261222/README.md)
passes **710 actual calls across 205 scenarios**, including continuous state
histories and the original full-width-number regression. Two HIA functions
change; the remaining twenty functions and both complete providers are retained.

The [normal CPL3 guest integration](docs/native-task-pair-syscall32-guest.md)
passes **32 PC/Q35 boots and 240 observed owner entries**: 32 initialization,
32 PIT transfers and 176 syscall entries, with 112 syscall returns. All sixteen
images retain the original stack policy; the syscall requirement is
59,152/262,144 bytes. The [complete guest evidence](validation/task-pair-syscall32-guest-20261222/README.md)
retains the first failed high-RAX timer-arm case, its read-only comparison fix,
the complete successful rerun and separate saved verification. Native and guest
counts have separate source and execution attribution.

Both source gates and the explicit build/test stages are available from the
main Makefile. Physical task leases, default scheduling, fork/clone and resource
reclamation remain integration work. Production still selects runtime101 and
full Linux acceptance remains **HOLD**.

## Runtime101 source-attributed qualification — 2026-12-21

The [runtime101 ledger](validation/runtime101-source-attributed-completion-20261221/README.md)
now retains all **82 scoped qualification records**: 80 original completed
targets and two independent saved-evidence completions. All 80 original
reports were reread at their exact recorded identities; the archive preserves
all 82 complete reports in 85 members and 142,974,789 original bytes.

The [owned-path completion](validation/native-owned-stat-observer-20261221/guest-r2-path-saved-completion/README.md)
qualifies 122 historical returns. The
[CLOEXEC completion](validation/native-ioctl-cloexec-saved-completion-20261221/README.md)
qualifies 344 historical returns across eight original PC/Q35 cases, with
both original input-verifier calls, two Linux-reference replays, and all 40
original/replayed observer outputs byte-identical. Its eight positive controls
and 38 preserving refusals pass. Independent root readback covers all 2,172
members and 197,847,280 original bytes in the two CLOEXEC evidence generations.

These records retain their explicit source revisions and the same frozen
101-object image. Saved completion adds no guest boot or syscall execution;
the original failed reports and cancelled Make records remain unchanged.
The next selected default candidate still requires its own current-source
82-target execution. Full Linux acceptance remains **HOLD**.

## Complete-frame and owned-getcwd qualification — 2026-12-21

The current ordinary frame passes **7,004 actual machine-code calls** across
the base, process, fstat, path-stat, newfstatat and getcwd phases. The run checks
**125,811,936 complete-root bytes**, **1,344,768 canary bytes** and 14,008 ordered
trace events. Independent saved-trace readback repeats the full-byte and object
binding checks without another native call. This campaign reuses the qualified
32-object image; it is not another compiler or prelink run. Its 761 getcwd calls
are a subset of 7,004, not additional coverage. See the
[full-frame checkpoint](validation/native-vfs-frame-full-20261221/README.md).

The additive owned-getcwd HIA candidate now has **two actual, identical native
compiler outputs**, with 20 ABI records and 37 external relocations. Complete
compiler/source evidence and a no-execution readback are retained. A new
fail-closed provider reader binds 19 direct imports, 37 candidate call sites and
10 ordinary internal relocations, while rejecting stale newfstatat evidence.
Its 42 mutation tests use explicit object fixtures, not a newly qualified mixed
runtime. A fresh targeted run passes **117 tests in four suites**. See the
[owned compilation checkpoint](validation/disk-init-getcwd-owned-native-20261221/README.md)
and [provider-binding checkpoint](validation/disk-init-getcwd-owned-provider-binding-20261221/README.md).
Actual owned copies, privileged mixed-profile admission, stack/entry integration
and guest syscall 79 remain open. The default image is unchanged; full Linux
acceptance remains **HOLD**.

## Fixed-root getcwd frame source — 2026-12-21

Syscall 79 now has an applied, exactly reversible frame-source route into the
unchanged two-view getcwd owner. The memory build checks the complete current
source/ABI pair, pinned prior author, exact predecessor recomposition and full
owner-input closure. All existing non-79 routes and external providers remain
unchanged. The expanded isolated offline workflow passes **620 tests in 25
suites plus three author checks**; it performs no native calls or guest boots.

The added 29-test frame suite walks the actual seven-function HIA route over
**761 fixtures**, comparing **13,637,712 complete-root bytes** with independent
predictions. It checks logical loans, capture/size/pointer precedence and full
64-bit result publication without substituting an owner stub. The existing
native host harness now invokes the same fixture helper; its native execution
is qualified separately from these finite source checks. The fresh
[canonical-frame native checkpoint](validation/native-vfs-getcwd-host-20261221/README.md)
passes **761 actual machine-code calls** and compares all three complete roots
and their canaries. Two independent compiler invocations produce the same frame
object; a newly admitted 32-object graph retains 31 pinned dependency objects.

The separately published Linux reference retains **60 actual owned-buffer
calls** on host Linux 6.18.64: 48 successes and 12 ERANGE refusals. This is neither
HIA execution nor validation against the pinned Linux 7.3.4 source. See the
[reversible frame contract](docs/native-vfs-frame-getcwd.md),
[frame source checkpoint](validation/native-vfs-frame-getcwd-20261221/README.md)
and [bounded Linux reference](docs/getcwd-linux-reference.md). The new
[complete-root regression checkpoint](validation/native-vfs-getcwd-frame-20261221/README.md)
retains the current 620-test run, 761 source walks and a fresh separate 60-call
Linux reference. The source and native campaigns are separate observations;
neither includes guest or owned-usercopy integration. A fresh rerun after the
owned-frame candidate publication also passes all 620 callback-workflow tests.
Full Linux acceptance remains HOLD.

The separate [owned-frame candidate](docs/disk-init-getcwd-owned-frame.md)
adds an ordinary-HIA two-byte staging/planner/transfer coordinator while
preserving the existing owned frontend for non-79 calls. Its dedicated offline
workflow checks exact derivation, full-root source contracts and 34 additional
build/readback refusal tests. The reproducible build entrypoint requires the
existing locked User-view compiler, two identical outputs and the exact
20-record/37-relocation contract; offline mock outputs are not native evidence.
The fresh joint offline run passes **677 tests in 27 suites and four author
checks**, with all 123 bound inputs unchanged. It is not installed in the
default runtime. Subsequent actual compilation is recorded separately above;
candidate native-execution and guest credit remain zero. See the
[build-binding checkpoint](validation/disk-init-getcwd-owned-build-20261221/README.md).

## Standalone fixed-root getcwd owner — 2026-12-21

Ordinary HIA now owns the standalone syscall-79 contract for the immutable
resident cwd `/`: full-width output pointers and capacities, the raw two-byte
`/\0` result, size-before-pointer refusal order and unchanged roots on refusal.
The two-view owner has no imports or external calls. All **4,651 a priori
fixtures** agree with a bounded source walker; **26 owner/oracle tests** and the
complete expanded **519-test, 21-suite offline workflow set** pass, including
**27 native-harness contracts**. An isolated test-entrypoint import failure is
repaired and covered by its own regression. The opt-in native harness retains
ordered complete-root/canary observations and saved-trace replay; its default
entry point does not compile, load or execute native code.

Frozen `14f71c9` now also passes **4,651 actual HIA native calls**: 4,281
publications and 370 preserving refusals. A separately completed reader rehashes
all 132 retained artifact members and replays 9,302 ordered trace events without
additional native calls. It compares complete roots and canaries with the same
oracle; replay is not an independent semantic proof. Native frame qualification,
owned usercopy, real guest syscall 79 and a mutable cwd remain separate obligations. See the
[fixed-root getcwd contract](docs/native-vfs-getcwd.md),
[native execution harness](docs/native-vfs-getcwd-execution.md) and
[source-bound checkpoint](validation/native-vfs-getcwd-20261221/README.md).
Full Linux acceptance remains HOLD.

## Bounded absolute-root metadata — 2026-12-21

The HIA newfstatat resolver now admits NUL-terminated absolute names containing
1..63 slashes and selects the immutable resident-root identity. The integrated
frame, ABI bindings and optional `--root-paths` guest plan are updated together;
the default plan, public roots and unchanged functions retain exact inverses.

The source-bound standalone campaign now passes **14,715 actual HIA native
calls**: 9,353 publications, including 2,577 absolute-root and 908 empty-cwd
records, and 5,362 preserving refusals. Current follow-up validation passes
**466 offline tests in 18 suites**. Four deterministic author checks and the
14,715 a priori fixtures remain separately recorded.

A separate Linux 6.18.64 host reference passes **240 explicit libc syscall
cases**: 222 successes and 18 expected flag errors. It compares independently
opened host-root metadata, not the HIA root's attributes or pinned Linux 7.3.4.
Two initial fresh-image attempts stopped at Python 3.14 mock context-manager
fixture incompatibilities before compilation; both test-only repairs pass on
Python 3.12, 3.13 and 3.14, and both failed attempts remain recorded. The third
frozen snapshot, `eb007516`, builds a separately verified **101-object image**.
Its root-path metadata campaign passes **four real PC/Q35 boots, 188 captures,
186 completed returns, eight absolute-root and four cwd calls**. It compares
96 complete stat records and 29,760 return-register bytes. Other fresh-image
regression campaigns remain separately pending. See the
[root-path checkpoint](validation/native-vfs-newfstatat-root-path-20261221/README.md).
Full Linux acceptance remains HOLD.

## Fixed resident-root cwd metadata — 2026-12-21

The HIA newfstatat owner now defines immutable root-directory metadata for
empty-path `AT_FDCWD` with `AT_EMPTY_PATH`. Its private emitter publishes an
independently specified 144-byte stat record without treating root identity 3
as a canonical file-inode slot. Existing file metadata and public ABI roots
remain unchanged.

The source increment passes **360 offline tests in 13 suites** and four
deterministic author checks. Frozen `b835471` now also passes **11,920 actual
native host calls**: 6,776 publications, including 908 fixed-root records,
and 5,144 expected refusals with complete roots and canaries preserved.
Its fresh **101-object runtime image is built and independently verified**
against 548 source inputs. Its metadata campaign now passes **four real PC/Q35
boots, 188 syscall captures, 186 completed returns and all four cwd records**.
The two terminal calls do not return; 88 successful stat records contribute
12,672 compared bytes. Separate normal and readonly campaigns each add 12
boots and 308 completed returns; twelve static campaigns pass 1,021 refusal
controls. A separately completed timer campaign adds four boots, 308 captures
and returns, 710 actual CPL3 interrupts and 35 additional idle interrupts.
The separately completed loader-refusal campaign adds four guest boots and six
native retirement calls, but no guest syscalls. Five completed guest campaigns
therefore total **36 boots, 1,112 captures and 1,110 returns**; the six native
retirement calls are counted separately. Remaining static campaigns stay open;
these b835471 receipts do not qualify the later root-path source.
See [the source-bound cwd checkpoint](validation/native-vfs-newfstatat-resident-cwd-20261221/README.md).

Separately, the earlier frozen `1a5da05` image now passes **36 PC/Q35 boots,
1,112 syscall entries and 1,110 returns** across all five bounded guest
campaigns, plus 12 static campaigns with 1,021 refusal controls. Its four
loader-refusal boots execute zero guest syscalls; six separate native
retirement calls are not included in the syscall total. Those counts do not
qualify the changed cwd source. Full Linux acceptance remains HOLD.

The separate [Linux empty-path reference](validation/newfstatat-empty-path-linux-reference-20261221/README.md)
passes 22 explicit libc syscall cases on the current Linux 6.18.64 host and
33 offline contracts. It is neither pinned Linux 7.3.4 execution nor HIA
execution, and the workflow invokes only its default offline mode.

## Runtime101 native callback dispatch — 2026-12-21

The default image now appends the native HIA callback dispatcher while
preserving the complete 100-object predecessor: **101 native objects and
25 assembly CALL sites**. Assembly transports the full bridge result from
RAX to R9; the dispatcher reuses the original finish provider at index 90.
All four stack capacities and their original safety margins are unchanged.

The native host campaign passed **1,125 executed dispatch calls**: 885
ordinary-buffer, 232 protected-dispatch and eight compiled-control calls.
Eight offline suites passed **260 regression cases**. Two complete
finalization readbacks and an independent saved verification/inventory
passed, binding **548 captured inputs**, both complete ELF images and
21,936 retained build artifacts. Current-image boot-stack controls passed
**48 actual refusal checks**.

The original build encountered a temporary-file quota failure during full
readback. Its FAIL record is preserved; the reviewed finalizer publishes a
separate create-only BUILT record after complete re-verification, without
recompiling native objects or claiming guest execution.

Fresh qualification of the earlier frozen `da1ceca` runtime101 image has passed **32 real
PC/Q35 boots, 924 syscalls and 924 completed returns**: 12 boots and 308
calls/returns each on normal and read-only media, four timer boots with 308
calls/returns, and four loader-retirement-refusal boots with zero syscalls.
Timer execution observed 722 CPL3 interrupts and 36 additional idle interrupts.
All four campaigns bind the same finalized report and full image bytes.
Fifteen completed static campaigns have passed **1,268 refusal checks**.

Import-prepare binding found an old
100-object assertion inside the validator; its FAIL report is preserved and
receives no refusal-control credit. The exact-inventory fix passes 117
synthetic traversal/accounting tests and now also passes on the fresh
101-object `1a5da05` runtime: 18 refusal controls and both ELF consistency
checks. Provisional reports receive no completed-case credit.
**No runtime100 boot or syscall count is credited to runtime101.** The
aggregate checkpoint remains `runtime_qualified=false` and
`full_linux_acceptance=HOLD`; the individual normal/read-only campaign PASS
records do not close the full target matrix or Linux compatibility ledger.

The Make entrypoint also accepts an explicit `DISK_INIT_RUNTIME_REPORT`
without rebuilding or mutating the managed cache. Its 14 new offline tests
bring the entrypoint regression run to **274 cases in nine suites**. Full
production readback remains mandatory; stale source identities still fail.
The integrated leading-slash and exact-inventory changes, plus the explicit
Linux pathname reference, now pass **331 offline tests in eleven suites** and
four deterministic author checks. A separate source-frozen `1a5da05` image
has completed a fresh 101-object build and independent saved verification.
Its updated newfstatat campaign passes **four actual PC/Q35 boots, 188 entries
and 186 completed returns**, including 106 newfstatat calls and bytewise
comparison of 84 complete stat records (12,096 bytes). Two terminal calls do
not return. These are new-image observations, not additions to the old
`da1ceca` campaign totals; other current-source campaigns remain in progress.

See the [integration contract](docs/native-disk-init-callback-dispatch-runtime.md)
and [identity checkpoint](validation/native-disk-init-callback-dispatch-runtime-20261221/README.md).
The whole-Linux ledger still contains **17 gates (12 in progress, five not
implemented), 422 syscall rows (40 in progress, 382 not implemented), and
347 families (three in progress, 344 not implemented)**. Neither the complete
inventory nor the full kernel rewrite is marked finished.

## Retained runtime100 loader retirement qualification — 2026-12-21

Published [`64950595`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/64950595c9b3a13697d6dde5d1b70a4cd0bf7665)
moves loader-alias retirement coordination and its complete count/status
publication into native HIA. The default image retains all 99 predecessor
objects in order and appends one closed coordinator: **100 native objects and
25 assembly CALL sites**.

The fresh build, independent saved verification and every selected core
qualification completed successfully. The primary static inventory contains
**962 refusal checks**: 468 existing checks, 308 timer checks and 186 loader
checks. A separate saved replay verifies those same 186 loader cases without
adding execution credit.

| Actual guest campaign | PC/Q35 boots | Syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| Normal media | 12 | 308 | 308 |
| Read-only media | 12 | 308 | 308 |
| Timer | 4 | 308 | 308 |
| Loader retirement refusal | 4 | 0 | 0 |
| Total | **32** | **924** | **924** |

All 538 runtime inputs and both complete ELF images are bound to the build
record. Qualification covers 13 compiler profiles: 12 top-level compiler
identities plus the separately recorded IRQ profile; 11 top-level directory
qualifications are counted in their own scope. All four original stack
reservations and margins are unchanged.

The [integration contract](docs/native-disk-init-loader-alias-start-runtime.md) and
[complete report package](validation/native-disk-init-loader-alias-start-runtime-20261220/README.md)
contain the source, image and process identities. The
[targeted CI evidence](validation/native-disk-init-loader-alias-start-runtime-20261220/ci-compatibility/README.md)
has its own executed assertion-prefix checks. The independently repeated
runtime cache reproduces the same 538 source identities, ordered 100 objects
and both ELF byte images.

The 82-target matrix remains a separate obligation. Its current 75-target
execution attempt passed nine targets before cancellation during
`test-disk-init-fault-stack`; the cancellation record does not identify its
origin. The attempt remains stopped and has no complete-matrix PASS. Its
[pinned Linux reference](validation/native-disk-init-loader-alias-start-runtime-20261220/linux-reference/README.md)
has two Linux boots and 492 calls, counted separately from the native HIA
campaigns above.

The runtime101 callback-dispatch successor is integrated above; its fresh
qualification remains separate from this retained runtime100 evidence.
The whole-Linux ledger remains open.

## Retained runtime99 timer qualification — 2026-12-20

Published [`0317e44`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/0317e44eae8d1325b16c9bc3645fc8b75d0cd36d)
moves default timer activation and full 64-bit count/status publication into HIA.
The default image preserves its 98-object predecessor and links one caller:
**99 native objects and 25 assembly CALL sites**.

Fresh R3 build and independent saved readback passed, together with **776 static
refusal checks**. Normal media, read-only media and the timer campaign completed
**28 PC/Q35 boots, 924 actual syscalls and 924 returns**. Timer observations
recorded 760 CPL3 IRQs and 34 additional idle IRQs. All four stack capacities
retain their original three-times-maximum plus 4,096-byte reserve.

The [integration contract](docs/native-disk-init-timer-activate-runtime.md) and
[complete report package](validation/native-disk-init-timer-activate-runtime-20261220/README.md)
bind all 529 runtime inputs, both images and actual process outcomes. The
separate targeted CI run passed its current-runtime assertion prefixes.
Complete workflow/matrix execution retains its own qualification.

The runtime100 loader-alias successor is qualified above. The whole-Linux
ledger remains open; retained checkpoint counts below stay attributed to
their original sources and campaigns.

## Retained runtime98 startup qualification — 2026-12-20

The runtime98 checkpoint uses
`arch/x86_64/disk_init_syscall_start_boot.S`: **98 native objects and 25
assembly CALL sites**. One native HIA coordinator owns the GS-before-SYSCALL
setup sequence, while the unchanged 97-object prefix and both complete loaded
images remain bound to their build records.

A fresh build and all seven selected binding/stack campaigns passed, including
**468 rejection checks**. The normal-media and read-only-media campaigns each
passed all 12 PC/Q35 cases: **24 boots, 616 actual SYSCALL entries and 616
completed returns** in total. All four existing stack limits and their
three-times-maximum plus 4,096-byte reserve remain unchanged.

See the [runtime integration contract](docs/native-disk-init-syscall-start-runtime.md)
and [source-bound results](validation/native-disk-init-syscall-start-runtime-20261220/README.md).
Its timer-activation successor is qualified above; callback-dispatch integration
continues separately. The
whole-Linux ledger remains open. Earlier sections retain the results and
runtime boundaries of their explicitly named source checkpoints.

## Retained component checkpoint and runtime boundary — 2026-12-20

This update is bound to published main checkpoint
[`89c7724ebb024ab33f052d32e7ceaf36306a4610`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/89c7724ebb024ab33f052d32e7ceaf36306a4610).
The retained campaigns below remain attributed to their original sources.
The newly published components have the following separate qualification:

| Component | Completed evidence at this checkpoint | Default-runtime boundary |
| --- | --- | --- |
| [Serialized accounting owner](docs/native-task-accounting-owner.md) | Final r2: 2,194 native entries; three objects; maximum required stack 23,824/65,536 bytes; saved replay passed | Supplied PID/incarnation/revision and aggregate records are checked under exclusive serialization; live scheduler acquisition, physical usercopy and default routing are not qualified |
| [Getrusage stack-v2](docs/native-task-getrusage-stack-v2.md) | 1,091 subject entries and three separately counted compiled controls; required stack 56,272 bytes for planner, 62,416 for copyout and 65,344 for frame | Both standalone production graphs fit the unchanged 65,536-byte rule; real guest copyout, actual runtime caller/stack ownership and default syscall 98 remain open |
| [GS/SYSCALL startup](docs/native-disk-init-syscall-start.md) | 144 ordinary-provider subject entries and 576 control entries; 12 PC/Q35 boots, four actual SYSCALL entries and two SYSRET returns; required stack 18,304/65,536 bytes | The independent guest qualifies the component; the default runtime98 integration is not accepted |

The fixed source's production builder still selects
`arch/x86_64/disk_init_boot.S` and requires **97 native objects and 26 assembly
CALL sites**. That assembly still calls the GS and SYSCALL setup providers
separately. The separately prepared runtime98 candidate has no accepted
default-image qualification in this published checkpoint. Component guest
results do not substitute for its complete image, stack and regression evidence.

The independently prepared loader-alias-retirement coordinator and its
16-file evidence package remain local, awaiting recovery and independent
integration readback after the executor became unavailable. They are not part
of this published checkpoint or its default image. A separate local
owner-to-getrusage composition is incomplete, has no qualified host subject
campaign and is outside this published and accepted component set.

The coverage ledger at this source contains **17 gates: 12 IN_PROGRESS and
five NOT_IMPLEMENTED; 422 syscall-table rows: 40 IN_PROGRESS and 382
NOT_IMPLEMENTED; and 347 source-family obligations: three IN_PROGRESS and
344 NOT_IMPLEMENTED**. The three partial family rows are `drivers/block`,
`drivers/virtio` and `fs/ext2`. No complete obligation is verified.
Both completion flags remain false and full Linux acceptance remains **HOLD**.

A read-only count of the complete Git tree finds **440 `src/` .hepta paths**
and **41 non-HIA target-source paths** under the closure checker's suffix rule.
This is a static path inventory, not a fresh complete closure-check execution
or a completion percentage. Historical 424-source and older syscall-count
snapshots below retain their exact-source attribution.

## Workspace retirement with owner v2 — 2026-12-20

Main now includes the independently qualified owner-v2 retirement graph and
its complete retained source and evidence. The integration imports 175 existing
files and preserves the 250 distinct inputs from the original owner and
retirement campaigns. The original owner remains available.

| Retirement export | Previous required stack | Owner-v2 required stack | Unchanged capacity |
| --- | ---: | ---: | ---: |
| Check | 70,336 bytes | 63,568 bytes | 65,536 bytes |
| Prepare and validate | 70,576 bytes | 63,808 bytes | 65,536 bytes |

The refactor places metadata checks and subsequent scans in sequential native
functions. The original `3 * (call_stack + 8) + 4096` rule still applies to all
14 export graphs and seven complete objects. Original qualification records
retain 2,381 owner calls and 18,849 retirement calls; the independent saved
replay adds zero subject calls. The original final-replay EDQUOT failure and
its later successful replay remain separate records.

The [integration review](docs/retirement-owner-v2-main-integration-20261220.md)
and [source manifest](compatibility/retirement-owner-v2-main-integration-20261220.json)
bind every imported blob and qualified input. A fresh unchanged-workflow
[run 50617949873](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50617949873)
was queued at integration candidate
`9a8eac1a96b0b092362e0d26f770f189b6423386` and has since completed successfully.
That execution credit belongs to the exact candidate and remains separate
from the historical component qualification and later main sources.

The standalone retirement stack blocker is resolved for this exact owner-v2
graph. Physical ownership, live retirement, task activation and default-kernel
integration still require their own runtime evidence. Full Linux acceptance
remains **HOLD**.

## Native process accounting integration — 2026-12-20

Main now includes the HIA CPU-time and resource-usage providers, adjusted
snapshots, supplied-value `getrusage` selection, and the ordinary `wait4`
resource-accounting step. These additions preserve the existing default image
entry points, assembly, root Makefile and runtime workflows.

| Component | Actual native calls | Independent saved replay | Complete evidence |
| --- | ---: | --- | --- |
| CPU-time values, adjusted snapshots and resource values | 323 + 209 + 142, in three separately recorded campaigns | All three passed | [Accounting campaign](validation/native-task-accounting-main-20261220/README.md) |
| Supplied-value `getrusage` | 223: 211 production, 12 controls | Passed; zero additional calls | [350-file archive](validation/native-task-getrusage-values-step-20261220/README.md) |
| Bound-child `wait4` resource accumulation and consumption | 1,958: 1,926 production, 32 controls | Passed; zero additional calls | [Wait4 campaign](validation/native-task-wait4-rusage-step-20261220/README.md) |

The two new compositions retain all 206 distinct qualified source inputs:
194 for `wait4`, 88 for `getrusage`, with 76 shared inputs. The original
accounting integration gate still checks its 97-file closure. Each component
retains its exact HIA source, complete native graph, original providers,
guarded observations and original failure records. Their measured standalone
stack requirements fit the unchanged 65,536-byte policy.

`getrusage` selects SELF, CHILDREN or THREAD from coherent supplied aggregates
and publishes after a full-width zero provider status. `wait4` binds the child
PID, incarnation and event, accumulates usage and consumes the terminal event
on private state, then publishes after every provider succeeds. Repeated
consumption cannot accumulate the same usage twice. Actual scheduler sampling,
blocking/wakeup, user copyout and default syscall dispatch remain integration
work. Full Linux acceptance remains **HOLD**.

### Supplied-accounting getrusage transport evidence

Mapped copyout, captured-frame publication and a separate owned-page transport
now have complete retained component evidence. The following three batches
account for **1,021 top-level HIA entries and 42 actual host Linux calls**.
They add **zero guest executions and zero real privileged-copy executions**.

| Completed batch | Top-level HIA entries | Actual host Linux calls | Retained evidence |
| --- | ---: | ---: | --- |
| Original mapper/frame reference comparisons | 54 + 72 = 126 | 21; frame reuses that corpus | [Original reference archive](validation/task-getrusage-native-20261220/README.md) |
| Fresh cached observers: full host campaigns and fresh reference comparisons | 409 + 231 + 54 + 72 = 766 | 21; frame reuses that new corpus | [Qualified cached archive](validation/getrusage-cached-observers-v1-20261220/README.md) |
| Owned-page transport with ordinary terminal doubles | 129 across 127 cases | 0 | [Owned component archive](validation/task-getrusage-owned-copyout-20261220/README.md) |

The owned campaign includes 116 entries with the original planner and 13
controlled-planner entries. Its 82 nested terminal-double calls are already
inside those top-level entries and receive no additional entry credit. The
six-object production graph was compiled and bound; its privileged library
was never loaded for host execution. Interrupted campaigns and the failed
initial packaging attempt remain separate records with no complete-campaign
credit. Successful saved replays add zero subject calls.

Mapped/frame stack requirements are 29,152/37,504 bytes under the unchanged
65,536-byte policy. The original owned graph requires 72,880 bytes and retains
its original **65,536-byte HOLD**. The separately qualified stack-v2 graph above
requires 62,416 bytes. The original graph's separate profile checks feasibility against
the existing source declaration of 262,144 bytes; the actual integrated caller
and runtime image are still unqualified. The cached workflow has passed
static source/pin/replay review; no remote CI execution success is claimed here.

Default syscall 98 dispatch, authenticated current-task accounting, complete
runtime stack binding and real guest usercopy remain open. The
[integration status](docs/native-task-getrusage-integration-status.md) binds
the three archive identities and retains the exact 41-path non-HIA inventory.
The broader 17 whole-system gates, 422 syscall-table obligations and 347
source-family obligations remain **HOLD**.

### Captured-frame owned transport

The next [owned-frame component](docs/native-task-getrusage-owned-frame.md)
retains the original owned body and frame adapter inside one allowed User-view
module. Its 125-case campaign passes 128 additional ordinary host entries and
independent saved readback. All raw-frame, owner, context and guard bytes are
checked. The six production objects, 185 source inputs and eight exported
stack graphs are bound in the [retained evidence](validation/task-getrusage-owned-frame-20261220/README.md).

Together with the preceding three batches, the continuation retains **1,149
top-level host HIA entries and 42 actual Linux calls**. The new 54 nested
terminal-double routes add no separate top-level credit. Real privileged
copies and guest executions remain zero in these host campaigns. This original
frontend requires 80,656 bytes under the separate source-declared 262,144-byte
component profile; its original standalone 65,536 and actual integrated caller/image
remain **HOLD**. The additive stack-v2 frontend above independently fits 65,536
bytes. Default routing and live accounting remain integration work.

### Independent cold reproduction and owned CI

An [AI395 cold reproduction](validation/task-getrusage-owned-ai395-20261220/README.md)
rebuilds the six original producers and the owned-copyout production graph.
All six objects and the complete 191,708-byte text segment match the retained
baseline. A separate exact sparse-checkout cold bootstrap also passes for all
six producers, with every reconstructed output byte retained and read back.

The [owned component CI](docs/native-task-getrusage-owned-ci-v1.md) now binds
191 Git inputs, both native graphs, the 129 plus 128 host entries and all four
saved replays. Its [source and sparse-bootstrap review](validation/task-getrusage-owned-ci-v1-20261220/README.md)
is complete. These builds and reviews add no component host or guest entries;
an actual successful GitHub Actions run remains a separate observation.

## Retained HIA runtime integration work — 2026-12-18

Runtime93's descriptor-activation source
[`d587079d`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d587079d7b23d7cb5756756c872e8c837f77171c)
has passed its unchanged **12-campaign workflow**, including **34 actual guest
boots, 766 syscalls and 760 completed returns**. The verified result and original
compressed report were published on main in
[`bd4060f2`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/bd4060f29d072f6f406da60d04550220a3ee96d5).
See the [source-bound qualification](validation/native-disk-init-runtime93-qualified-20261218/README.md).
The full current-image runtime matrix remains a separate gate.

The [runtime94 paging-activation source](https://github.com/TrillionniumFoundation/HeptaKernel/commit/78e406b69b839ae5133cd40a5f8eed0489d45afe)
moves CR3/PIC sequencing into HIA. Its corrected build entry point requires
94 objects and 24 assembly CALL sites. Its fresh complete build and all 17 focused campaigns passed, including
1,154 host entries, 368 transport entries, 98 new binding controls and 38 actual
guest boots. The full report is retained in the
[runtime94 qualification](validation/native-disk-init-runtime94-qualified-20261218/README.md).

Runtime95 source [`d420f7ae`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/d420f7ae9447ef69dd580af6b6b69ca96d3f6b32) moves descriptor invocation counting and
result publication into
[one ordinary HIA coordinator](docs/native-disk-init-descriptor-start-runtime.md).
Its six machine argument words describe a 2,128-byte request, a 4,216-byte
tables/observation aggregate and a 72-byte GDT. Only the 16-byte observation moves into existing padding after TSS;
GDT, IDT, TSS, every context and all four stacks keep their addresses. The old
observation slot remains reserved padding. The existing descriptor constructor
is shared unchanged, with its u32 result explicitly zero-extended to u64.

The runtime95 build contract requires **95 native objects**, **94 preserved
predecessors**, one added two-object ordinary graph and **24 assembly CALL
sites**. The existing three bootcall metadata blocks stay 2,656 bytes with eight
records and five external calls. Its independent component build and host suite
passed **892 calls to the unchanged coordinator plus 10 compiled controls**.
Those 892 comprise 732 original-provider graph calls, 120 controlled-provider
calls and 40 protected-memory calls. The bounded ELF64/ELF32 layout check rejected nine altered layouts. The exact
production argument/call/guard fragment also passed 384 HIA calls with 48 zero-status
admissions and 336 nonzero-status returns. The six component files and original
reports are published in [commit86546fc9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/86546fc9bf239362e588caa4e5eae39d0466fbec).
The fresh complete runtime95 build and all **21 individual campaigns passed**,
including **42 actual guest boots, 1,074 syscalls and 1,068 completed returns**.
The original final aggregation failed on an incorrect compiler-inventory
assertion. [Checker correction `b21d94a3`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b21d94a3eaeec9e20b593fd56f4cd1ab9d78d585)
verifies the exact 11 top-level identities plus the separate timer IRQ profile,
its release lock and qualification report. An independent corrected aggregation
has passed against the unchanged `d420f7ae` source and all original reports.
It performed no additional native or guest executions; the original failed
aggregation remains retained. See the [complete source-bound result](validation/native-disk-init-runtime95-qualified-20261218/README.md). The
complete 502,088-byte input manifest is now also published in
[recovery commit `f8ce0c57`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f8ce0c5735ae205ab2dbed322b23fd831409a915),
with its original complete SHA-256 and reproducible recovery source.

The four stack proofs retain the original 3× maximum plus 4,096-byte reserve:
boot requires 65,056/65,536 bytes, fault 16,048/16,384, and syscall-exit and
callback completion each 172,048/262,144. The 6 process guests qualify a bounded
single-init exit path; general process ownership, wait/reaping and signals
remain separate obligations. The full current-image 82-target matrix is also
separate from these focused campaigns.

The independent device-preparation component is published in
[`fe122bf8`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/fe122bf879acd57be911ab58950244c770e6f5b7),
with 429 component calls. Its runtime96 integration candidate
[`f0665c86`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f0665c86b066403a75f33e584107eb8c087aa03b)
moves device clearing, readiness, phase 3 and the snapshot count into HIA.
Its copied production transport passed 256 native calls and 128 actual-root
reuses; independent saved-data readback passed. The original fresh build and 24-campaign workflow at this frozen source have
completed with an authoritative process exit 0 and complete, durable output.
GitHub run [50291831918](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50291831918)
completed successfully at that exact source with 96 objects, 24 campaigns and
42 actual guest boots. Its execution credit remains attached to that source.

The import-preparation component is published in
[`f1aee20b`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/f1aee20bebcd18a359fb4d17822a8b9f1fd98ed9).
It moves phase 4 and the wrapping import count into one ordinary HIA owner,
checking the full 64-bit length before access and preserving the other 496
runtime bytes. Its original component build and **616 host calls** passed:
608 successes and 8 shape refusals, including 3 high-word lengths. The
[component evidence](validation/native-disk-init-import-prepare-component-20261218/README.md)
retains the original reports and both failed setup attempts. Its production
snapshot-guard transport has separately passed 576 attempts: 128 actual HIA
entries and 448 upstream refusals. Pure saved-artifact readback checked 545
identities, 170 source inputs and 188 artifacts with zero additional native
or guest executions. The integrated runtime97 source now carries this owner
through the production builder, image binding, shared qualification reader and
12 workflow profiles. Its bounded static fixture passed two ELF encodings,
26 assembly CALL sites and 18 rejected custody/physical controls while retaining
the original native objects. That fixture contains 10 objects and executes no
native or guest code. The fresh full 97-object image and all 27 focused campaigns
have now passed at source
[`61aaef44`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/61aaef44a4035141cdaa0827238610fbf999b045),
including four unchanged-capacity stack proofs, 42 actual guest boots,
1,074 syscalls and 1,068 completed returns. Main was fast-forwarded to that exact
qualified commit, retaining the runtime95 evidence commits. The
[completed-job readback](validation/native-disk-init-runtime97-qualified-20261218/README.md)
preserves the original job log, all successful step conclusions and the canonical
report identity. The separate 82-target matrix at that source,
[run 50422014620](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50422014620),
completed with conclusion `cancelled`; it supplies no complete-matrix PASS.
The [integration source and evidence](validation/native-disk-init-import-prepare-integration-20261218/README.md)
keep component, transport, static and full-runtime results separate.

Native HIA [HMAC-SHA256](docs/hmac-sha256.md) remains qualified at its original
source. The [runtime91 core evidence](validation/native-disk-init-callback-finish-20261218/README.md)
preserves the complete build and six PASS campaigns in a verified, reconstructible
archive. Its normal/process SIGKILL outcomes remain unqualified; later-source
success does not rewrite those historical results.

The retained `1a7bf423` snapshot in the
[gap audit](docs/full-hia-rewrite-gap-audit-20261214.md) records 424 HIA source
files, including task-domain, callback-dispatch and timer-activation components.
The published-checkpoint update above separately records 440 .hepta paths.
The remaining whole-Linux obligations and complete-rewrite **HOLD** are unchanged.

The [cross-branch audit](docs/hia-branch-integration-audit-20261218.md) identified
existing task authority, paired-pool and versioned task-memory implementations.
These reviewed components and their fresh evidence are now on main. Reconciliation
of the wider wait/runtime branch and activation in the default disk-init kernel
remain separate integration work.

### Task-memory and timer components integrated on main

The following completed batches extend the runtime97 source baseline. Their
component and guest scopes are recorded with the original reports.

| Integrated layer | Completed evidence | Current integration boundary |
| --- | --- | --- |
| [Task authority and paired pool](docs/task-lifecycle-runtime97-integration-20261218.md) | 7,827 authority calls, 1,636 pool calls, and 16 actual PC/Q35 task-pair guest boots | The task-pair fixture exercises wait/exit and blocked-parent continuation; default disk-init scheduling remains separate |
| [Task-domain owner and paging](docs/task-domain-runtime97-integration-20261218.md) | 2,381 owner calls and 4,724 paging calls with complete ordinary-buffer readback | Live physical ownership and selected address-space activation remain to be connected |
| [Versioned VM graphs](docs/task-domain-vm-runtime97-integration-20261218.md) | Four complete native graphs; 4,461 state calls | State, request, transition and workspace records retain their separate versioned contracts |
| [VM request](docs/task-domain-vm-request-runtime97-20261218.md) | 4,600 attempted/returned calls, complete journal replay, 12,504 allocated roots and 1,296 address reuses | The request result prepares a private transition; it does not publish a live mapping |
| [Task-memory CI](docs/native-task-memory-main-ci.md) | Main workflow preserves four original compile jobs and the two locally qualified state/request behavior jobs | Workflow-definition checks have passed; each remote execution retains its own status |
| [Timer caller and coordinator](docs/native-disk-init-timer-activate.md) | Released timer-import profile, complete two-object graph, 882 host entries including 24 compiled controls | Full timer-activation image and guest qualification remain separate |

The main task-memory workflow keeps the original object, model, stack and
same-source assertions. Its six native jobs depend on an additional definition
check that reconstructs the complete original job bodies. The callback-dispatch
component likewise has its own completed ordinary-host evidence; integrating
that dispatcher into the default image requires fresh image and guest checks.

## Previously completed runtime qualification and component scope

Runtime source `255dbe3992576596bbbf57732f1fc01cb13714db` passed the complete
**82-target runtime matrix** in [run 49768412257](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49768412257).
All 34 job steps completed successfully, including provider restoration,
the final coordinated-runtime receipt and artifact upload. The
[retained original log, receipt and source readback](validation/callback-observe-full-matrix-8180-20261216/qualified-240-minute-run/README.md)
bind that exact source to **90 native objects**, 89 preserved predecessors
and 437 source inputs. Main was fast-forwarded to this qualified source.
This documentation/evidence update leaves the runtime source files unchanged.

The 82 requested targets and their order were retained when the job budget
was increased from 180 to 240 minutes. The previous incomplete run is retained
as historical evidence. The successful receipt records required/configured
stack sizes of 65,056/65,536 bytes for boot, 12,448/16,384 for fault and
172,048/262,144 for syscall under the original capacity policy.

The receipt was read from its complete JSON output in the original job log.
The original ZIP's identity is recorded from GitHub; independent whole-archive
export is tracked separately and was still queued at this documentation update.
Only the original completed run receives runtime execution credit. New jobs
triggered by a main push have their own statuses; this record does not claim
that all other main workflows or reruns have passed.

The 90-object graph adds HIA callback observation to the original fault and
terminal-exit publishers. Complete ordinary callback/IRET return qualification,
general fault recovery, nested entry and general Linux process semantics remain
open. Earlier 89-object/79-target and 87-object/71-target results below remain
attributed to their own historical sources.

The [heap prerequisites](docs/native-disk-init-brk-components.md) and
[inactive shared VM coordinator](docs/native-disk-init-shared-vm-coordinator.md)
are present in this source lineage. Their separate component receipts cover
bounded ordinary buffers or original compilation and static stack analysis.
The exact component source `126b8ea6` passed the
[ten-object compile/static gate](validation/shared-vm-components-8180-20261216/coordinator-compile-static/README.md)
with zero subject entries or native-library loads. Their external caller debt,
physical zeroing/publication/transfer, process binding and complete runtime
qualification remain open; their presence does not activate syscall 12.

Further HIA data-limit, brk-preflight, mmap-hint, ELF-accounting, resource-snapshot
and mlock component work is retained on `codex/hia-shared-vm-8180`.
The [memory admission integration guide](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e813060e6d7382ab11c5ecdf618b1cc1f9435ea1/docs/linux-memory-admission-components.md)
connects those source-bound results to the missing process/MM ownership,
coherent policy capture and active-runtime requirements.

The [coverage ledger](compatibility/coverage.json) records **41 syscall rows
in progress and 381 not implemented**; `brk` remains bounded preparation and
`getrusage` remains supplied-accounting component work.
No complete syscall obligation is accepted. All **17 whole-system gates,
422 x86 syscall-table rows and 347 source-family obligations** remain pending
as complete obligations. The syscall rows comprise 339 common, 47 native-64
and 36 x32-specific entries, with 386 distinct names. The special x32 rows are
not the complete x32 ABI. These overlapping inventories are not completion
percentages or an exhaustive count of behavior.
`inventory_complete=false`, `full_rewrite_complete=false`, and full Linux
acceptance remains **HOLD**.

## Owned TLS SET composition: original HIA graph qualified on PC and Q35

The [native mixed TLS prelink gate](docs/native-hia-tls-prelink.md),
[exclusive TLS owner](docs/native-disk-init-tls-owner.md), and
[SET coordinator](docs/native-disk-init-tls-set.md) now form one native HIA
call graph. It retains the original request planner, hardware snapshot and
selector-clearing SET objects with their separate ABI contracts. Five objects,
18 ABI records and eight external relocations pass native admission; sealed
object snapshots are used by both admission and linking. Complete original
text and metadata are checked after linking.

The [normal hardware campaign](docs/native-disk-init-tls-set-normal.md) executes
192 coordinator entries in two PC/Q35 boots: eight successful initializations,
72 applied SETs (40 FS and 32 GS), and 112 logical refusals. It checks 384
before/after hardware observations, 393,216 complete root bytes and 36,864 guard
and spare bytes. All 72 successful transactions advance the owner generation.
The complete fixture and original graph require 45,808 of 65,536 stack bytes
under the unchanged three-times-stack plus 4,096-byte reserve rule.

Separate ordinary campaigns execute 7,733 owner calls and 236 coordinator calls
with explicitly identified data-only provider doubles. They cover immutable
request/plan binding, stale generations, full-width current failure returns,
retained older APPLIED receipts, receipt mismatch and same-allocation reuse.
The mixed admission campaign executes 40 native gate calls. Counts from these
four campaigns remain separately attributed in
[the complete retained evidence](validation/tls-set-owned-20261215/summary.json).
The dedicated `native-disk-init-tls-set.yml` workflow rebuilds the released
producers and repeats all four campaigns, retaining original failure artifacts.

This qualifies the exclusive synchronous CPL0 component with the documented
kernel-GS, resident-root and caller-authority preconditions. Default syscall
158 still requires runtime task authority, the GET user-copy path and IRQ
integration that supports nonzero user GS. Production asynchronous ownership,
failed-owner recovery and full Linux acceptance remain open. All 17
whole-system gates, 422 syscall-table rows and 347 source-family obligations
remain pending; `full_hia_rewrite_complete` remains false.

The separate [shared OFD flag reference](docs/native-ofd-flags-linux-reference.md)
passes 604 fixtures on the Linux host and pinned PC/Q35 kernels, totaling
3,624 tested Linux calls. It binds shared O_NONBLOCK/O_APPEND, independent
descriptor flags and full buffer/file effects; it earns no HIA execution credit.

## Qualified TLS-call compiler and ordinary argument transport

The new `hepta.hia.program.tlscall.v1` producer is now released through
`compatibility/hia-tlscall/toolchain-lock.json`. Candidate source
`a53642f55595cd33d0dbb4d7909785da91d5a96f` passed
[run 49411140914](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49411140914).
After freezing the exact emitted lock, source
`3674c212e06ffd0466b3c8803ec6c21f128fe2be` passed a fresh strict released
validation in [run 49412236856](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49412236856).
Both original logs and complete printed receipts are retained in
`validation/tlscall-candidate-ci-a53642f5-20261214/` and
`validation/tlscall-released-ci-3674c212-20261214/`; the main adoption record is
`validation/hia-tlscall-main-adoption-20261214/`.

A subsequent fresh main validation at `1a143e1e75450e958dde4a80b0b711af15d61270`
passed [run 49415657641](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49415657641)
from 23:08:41 to 23:10:05 UTC on 2026-12-14. Its original evidence is retained
in `validation/tlscall-main-ci-1a143e1e-20261214/`. The complete 2,988-row source
map and emitted lock match the earlier released campaign. This is a separate
84-call ordinary transport run; it grants no real privileged provider, guest,
default syscall 158 or runtime98 qualification.

Each campaign independently produced two equal bridge executables and four
equal full native compiler generations. The full compiler is 890,814 bytes,
SHA-256 `47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4`.
Its HIA source has 139 functions, 1,905 blocks and 10,204 operations within the
unchanged producer bounds. Twenty-six old-profile objects remain byte-identical;
40 old-profile refusals agree; 60 new source refusals compile without executing
their objects. All 24 earlier locks and the original disjoint compiler are
preserved.

Each run performed 84 ordinary caller entries using 42 fully allocated roots
with two calls per root. The 86,016 root bytes, 10,752 ordinary canary bytes and
complete loaded text were checked. The 252 arithmetic-double entries and
84 ordinary-copy entries are attributed to the bound sequential control flow,
not independently instrumented provider counters. The measured component
requirement is 13,504 of 65,536 bytes under the original three-times-stack plus
4,096-byte reserve rule and unchanged canonical checker.

The receipt rereads 2,988 source rows and 3,520 output files. This adoption
preserves all 59 qualified project inputs: 51 already match main exactly and
eight are added. The root review independently checks their complete bytes,
both original logs and receipts, all 32 retained evidence files and all source
Git tree bindings. The original Actions ZIP metadata is retained; the root
review did not independently download and inspect every ZIP member.

The original profile manifest remains byte-identical to the qualified source;
its draft-stage annotations record provenance. Released status is established
by the frozen nested lock and the fresh strict released validation. This
qualification contains zero real privileged provider calls, zero real TLS
operations, zero usercopy transfers and zero guests. The separately qualified
TLS owner and mixed privileged native prelink gate are described above.
Default syscall 158 and full TLS runtime integration remain pending. The
default runtime at this component's source checkpoint was the qualified
87-object route. All 17 whole-system gates, 422 x86 syscall-table rows and
347 source-family obligations remain pending; full Linux acceptance is
**HOLD**, and `full_hia_rewrite_complete` remains false.

## Historical default-runtime CI after wait4 component adoption

Source `2ae686c3fb7ebea54d5c58483dc6008b838fdec0` completed
[run 49377033399](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49377033399)
successfully from 20:26:42 to 22:32:04 UTC on 2026-12-14.
All 34 reported steps succeeded, including the complete ordered 71-target
runtime matrix, the separate positional-provider gate and the final receipt.
The image at that source contains 87 native objects, preserves 86 predecessor
objects and 64 VM dependencies, and reports 406 source inputs. The image SHA-256
is `d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f`;
the boot-stack requirement remains 65,056 of 65,536 bytes under the unchanged
three-times-stack plus 4,096-byte reserve rule.

The complete 281,568-byte original API log, exact final receipt, 141 printed
observations, original workflow and ordered target list are retained in
`validation/main-runtime87-ci-2ae686c3-20261214/`. All 13 evidence files and
12 manifest payloads were independently rehashed; the original API log and
receipt match the retained Git bytes. Every existing file in the original
source tree remains identical on main except the two top-level status
documents. The Actions archive identities are retained from API/upload
evidence; their ZIP members were not independently downloaded by this root
collection.

This evidence qualifies the named default 87-object, 71-target campaign.
The separate 98-object, 97-target campaign remains pending. No historical
counts are added as new execution credit. Full Linux acceptance remains
**HOLD**, and `full_hia_rewrite_complete` remains false.

## Qualified native TLS SET with selector clearing

The [normal SET component](docs/native-x86-tls-set-commit-normal.md) now has a
fresh independent [CI qualification](validation/kernel-tls-set-ci-b40130b-20261214/README.md).
At source `b40130b2`, four newly rebuilt compiler generations are byte-identical,
and **27 ordinary subjects execute 745 host calls**. The original SET source is
compiled twice into the same **10,496-byte contract-8 object**. PC and Q35 then
execute **256 actual privileged entries: 80 APPLIED and 176 normal refusals**.

The successful cases include clearing the selected valid data selector `0x10`
as well as an already-zero selector: **40 SET_FS and 40 SET_GS** observations.
All 176 refused calls preserve an older APPLIED receipt, and none authorizes
completion from that stale receipt. The campaign compares **512 hardware states**,
**114,688 backing bytes** and **65,536 guard bytes**. Its complete synchronous
fixture requires **19,024/65,536 stack bytes** under the unchanged `3 × maximum + 4096`
policy. Clear and WRMSR path counts describe source-admitted paths, not direct
instruction traces.

The recorder rereads **1,085 source inputs** (68 project, 1,017 upstream) and
**8,583 output files**. This [main adoption](validation/tls-set-commit-main-adoption-20261214/README.md)
preserves all 52 existing project input blobs and adds the 16 remaining ones
unchanged. The separately attributed [local PASS](validation/kernel-tls-set-local-b482eca-20261214/README.md)
and [both original failed attempts](validation/kernel-tls-original-failures-20261214/README.md)
remain intact; their execution counts are not added to the CI campaign.

This qualifies the bounded normal CPL0 component under its explicit kernel-GS,
IF/DF and exclusion assumptions. Trusted task ownership, cache/plan consumption,
default `arch_prctl(158)`, asynchronous observers, fault recovery and real hardware
coverage remain unfinished. This component's source checkpoint used the qualified
87-object runtime; full Linux acceptance stays **HOLD**.

## Qualified normal native TLS base commit

The [HIA base-commit component](docs/native-x86-tls-base-commit-normal.md)
has passed separately attributed local and independent CI campaigns. CI source
`d2281232` performs **two PC/Q35 boots and 256 actual HIA entries**:
**64 applied writes** (32 SET_FS and 32 SET_GS) and **192 normal refusals**.
The gate compares 512 before/after hardware observations, 114,688 backing-buffer
bytes and 65,536 guard bytes. It includes 32 same-allocation receipt reuses;
an old APPLIED receipt survives all 192 refusals and authorizes zero failed calls.

The complete fixture requires **19,408/65,536 stack bytes** under the unchanged
threefold-plus-4,096-byte reserve policy. All **37 CI source inputs** and
**103 artifact files** were reread. The [original CI receipt](validation/x86-tls-base-commit-ci-20261214/README.md)
and [complete original CI archive](validation/x86-tls-base-commit-ci-artifact-d228-20261214/README.md)
are retained; root independently downloaded and verified all 142 archive members.
This [main adoption](validation/tls-base-commit-main-adoption-20261214/README.md)
preserves 26 existing source inputs and adds the remaining 11 unchanged.

The component requires CPL0, active kernel GS, clear IF/DF and an already-zero
selected selector. It checks the complete expected hardware tuple before writing,
changes exactly the selected base, and checks the full resulting tuple while
preserving the unselected base/selector and active kernel GS. This base-only
component still requires a zero selected selector; the separate SET component
above qualifies zero and valid data-selector-16 clearing. Task-cache commit,
pending-plan consumption, migration/NMI authority and default `arch_prctl(158)`
remain unfinished. Local and CI execution counts are separate.
This component retains its historical 87-object runtime context; full Linux
acceptance remains **HOLD**.

## Qualified raw wait4 request planning

The [HIA raw-argument planner](docs/native-task-wait4-plan-host.md) is retained
with its [independent CI](validation/task-wait4-plan-ci-20261214/README.md) and
[complete local receipts](docs/native-task-wait4-plan-local-evidence.md).
CI source `8950d002` passes **2,097 ordinary native entries**: 2,019 through
the original linked graph, 32 compiled normal-return controls and 46 bounded
controlled-provider wrapper entries. It checks **1,952 actual allocation
reuses** and **3,986,950 payload-plus-guard bytes**. The separately attributed
local campaign passes the same cases; its counts are not added to the CI run.

The HIA caller applies the Linux low-32-bit pid/options interpretation, retains
full-width identity fields and calls the unchanged original wait-plan provider.
The strict graph contains **two objects, six ABI records and one relocation**
at capacity24. Its maximum complete export graph requires
**32,752/65,536 standalone stack bytes** under the unchanged threefold-plus-reserve
rule. All **181 source inputs** are preserved exactly by this adoption: 170
already in main and 11 additions, with no changed input.

The fixed 128 PC/Q35 histories provide 384 native plan comparisons within that
campaign. Historical Linux forks, waits and exits are reread, not rerun or added
to this execution count. The earlier [ordinary comparison](docs/native-task-terminal-wait-linux-reference.md)
and its original evidence retain their separate attribution.

This qualifies raw request interpretation and private planning. Default
`wait4(61)`, actual task termination, scheduler block/wakeup, resource reclamation
and user copyout remain unfinished. This component's historical runtime context is the
87-object checkpoint below; full Linux acceptance remains **HOLD**.

## Qualified normal native TLS snapshot

The [standalone HIA snapshot](docs/native-x86-tls-snapshot-normal.md) is now retained with its complete source,
original local archive and two independently attributed CI runs. The latest
[isolated-checker qualification](validation/x86-tls-snapshot-ci-isolated-20261214/README.md)
at `1292c7c8` performs two normal PC/Q35 boots and **128 actual HIA entries**:
**32 successful snapshots** and **96 normal shape refusals**. It captures FS_BASE,
inactive user GS_BASE and the visible FS/GS selectors in the caller-owned
32-byte result. All calls use the fixture's stated CPL0, kernel-GS-active and
IF/DF-clear preconditions.

The gate compares 256 before/after hardware observations and retains the exact
1,836-byte original subject text. The complete fixture needs
**10,384/65,536 stack bytes** under the unchanged threefold-plus-reserve rule.
All 25 current source inputs and 89 artifact files are reread; the main adoption
[checks those 25 exact Git blobs](validation/tls-snapshot-main-adoption-20261214/source-closure.json).

This snapshot is a read-only component qualification. The separately qualified
bounded base-commit component is described above. General TLS SET, default
`arch_prctl(158)`, task/migration ownership and mixed-profile runtime composition
remain unfinished. The snapshot fixture's assembly setup does not qualify HIA
write primitives. Earlier local and CI counts remain separate and are not summed.

## Released compact lock restored; typed stack observer isolated

The integration at `186f959` changed a checker inside compact's frozen source
closure and caused a real released-lock failure. Repair source `a8dad105`
restores the canonical checker exactly and keeps the typed-buffer extension in
its own explicitly imported module. The original failure is retained in
[its source-bound evidence](validation/hia-compact-main-186-failure-20261214/README.md).

Independent [compact CI](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685)
now passes 204 ordinary calls and reproduces the complete 218,668-byte released
lock byte for byte, including all 53 frozen source inputs. Independent
[typed-buffer CI](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961646)
passes all four compiler generations, 37 original objects, 745 ordinary calls,
seven compiler refusals and the three accepted/five refused static stack cases.
Its full closure contains 68 inputs and 630 artifacts. A separate fresh
[local qualification and complete archive](validation/kernel-buffer-isolated-a8dad-local-20261214/README.md) also passes;
local and CI counts are not added together.

All original HIA compiler bytes, published locks and capacity/stack policies
remain unchanged. The full runtime workflow retains the running ref's job on
later pushes, so an in-flight exact-source qualification is not canceled.
The 87-object checkpoint below is historical; the current main qualification
is identified above. The separate 98-object integration needs its own evidence.

## Historical main 87-object revalidation

Main source `cc58073ab279f8ad483cfa2938867a76d5f2f04d` has now completed
all **71 runtime Make targets** and the following **9,762-call** positional-provider
gate. The [complete main log and original receipt](validation/runtime87-main-cc58073-20261214/README.md)
bind **87 native objects**, **86 preserved predecessors**, **64 VM dependencies**
and **406 source inputs**. This is a new execution of that exact main source.
Its separate workflow metadata snapshot contains 44 completed successful runs.

The 2,428,000-byte image has SHA-256
`d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f`.
It requires **65,056 of 65,536 boot-stack bytes** under the unchanged
**3x plus 4,096-byte reserve** policy. Paging-start retains 201 coordinator
entries, 17 compiled normal-return controls and 62 image-binding controls.
The earlier [source checkpoint](validation/paging-start-runtime-20261214/README.md)
at `ade4a88994329d67cfa590b4397501e364fc8934` and its 405-input
receipt remain separately attributed; the complete image bytes are identical.

The [component integration at 186f959](validation/component-integration-20261214/README.md)
added the standalone components below while retaining the 87-object runtime.
Its canonical-checker change caused the compact failure recorded above.
The isolation repair restores the released canonical checker and the original
exec-image and terminal/wait checker input. Historical component receipts remain
attributed to their original source commits.

## Newly integrated standalone HIA components and Linux references

| Component | Observed qualification | Scope retained |
| --- | --- | --- |
| [Read-only kernel selectors](docs/native-hia-kernel-segments.md) | Four identical native compiler generations; 128 HIA selector reads and 256 independent oracle reads; 35 old objects preserved | Selector reads only; no base write or task-switch qualification |
| [Typed kernel-buffer profile](docs/native-hia-kernel-buffer-qualified.md) | Four identical 912,902-byte native compilers; 27 ordinary subjects, 745 calls; 37 predecessor objects preserved; 66 source inputs and 628 artifact files read back | Export-only contract7 with fully allocated buffers; no mixed-profile composition or default TLS authority |
| [Exec-image private plan](docs/native-disk-init-exec-image-plan-host.md) | 3,336 ordinary calls; 7 objects, 16 ABI records, 10 relocations, capacity24; maximum standalone stack 49,648/65,536 | File snapshot, ELF metadata, layout and pages composed into a private plan; no live image replacement |
| [Normal terminal event and wait plan](docs/native-task-terminal-wait-host.md) | 5,678 ordinary calls, including 32 original witnesses and 32 compiled controls; 1 object, 4 ABI records, no relocations; maximum stack 32,752/65,536 | Serialized logical event publication and single-consumption plans; no actual task termination, scheduler block/wake or default wait4 |

The kernel-buffer [complete committed local archive](validation/kernel-buffer-local-423908b/README.md)
contains all 665 members, including the original compiler binaries, objects and
qualification traces. Its independent [successful CI](validation/kernel-buffer-ci-20261214/README.md)
is attributed to `423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`.
Counts from local and CI runs are not summed as additional coverage.
The [source-closure inventory](validation/component-integration-20261214/source-closure.json)
records every preserved project input and the explicit checker delta.

Two independently archived normal Linux references use the pinned Linux 7.3.4
commit on PC and Q35. The [TLS reference](validation/arch-prctl-normal-linux-20261214/README.md)
records **812 Linux arch_prctl calls**, **160 HIA plan calls**, **160 HIA validation
calls** and **648 HIA selector reads** across the two guests. Its separate host
run is not included in those guest counts. The [wait reference](validation/process-wait-normal-linux-20261214/README.md)
records **128 forks, 384 wait4 calls and 128 normal child exits**, with complete
status and guard observations; this reference executes no HIA owner.
These observations add no default HeptaKernel TLS or wait4 syscall qualification.

The separate [98-object candidate failure](validation/runtime98-ecda-failure-20261214/README.md)
is retained exactly: 41 matrix targets passed, one failed on the removed
`paging_reload_arguments_site` name, and 55 lack completion evidence.
That checkpoint recorded candidate `714ab7997fd5f64596843139509744251c3f663d`
as requiring a new complete run before any replacement of its qualified main runtime.
All **17 whole-system gates**, **422 x86 syscall-table rows** and **347
source-family obligations** remain pending. Full Linux acceptance remains **HOLD**.

## Qualified compact borrowed-view compiler

The [released compact profile](docs/native-hia-compact.md) at
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07` reproduces four
867,375-byte native executables and its complete measured lock in
**released mode**. All 53 source inputs match the candidate qualification.
The run passes **204 ordinary subject calls**, **24 native compiler-entry
calls**, 15 paired frame observations, 61 source refusals, 22 capacity cases,
six metadata controls and seven compiler controls. Its 144 original-provider
admissions are derived from the admitted graph, not an instrumented import
counter.

The [complete evidence](validation/hia-compact-released-20261214/README.md)
includes the actual downloaded artifact, exact lock bytes and validator report.
All 17 predecessor locks and the 10,000-instruction compiler ceiling are
preserved; the observed successor uses 9,991 instructions. Main requires the
frozen lock and uses an independent workflow/ref concurrency group. This
compiler integration preserved its qualified 87-object runtime checkpoint.
Consumer image stack bounds and guest behavior require their own validation;
this host result adds no Linux acceptance credit.

## Qualified standalone HIA NONBLOCK owner

The [ordinary owner campaign](docs/native-disk-init-nonblock-host.md) at
`506516d3af60f22a36f3b9a797a5c1bb312c3b2c` passes **36,459
original owner entries**, **27 compiled normal-return controls** and
**16,396 original-router calls**. Its independent Linux reference completes
604 fresh fixtures and 1,208 explicitly tested calls. The complete 87,424
saved records and 85,789 guarded-root blobs pass replay without adding
execution credit.

The graph has 24 objects, 55 ABI records and 36 relocations under the
unchanged capacity-24 gate, preserving all 23 original router objects. Its standalone
stack requirement is **23,680 of 65,536 bytes**. The
[actual CI receipt and complete log](validation/nonblock-host-20261214/README.md)
keep privileged calls and guest executions at zero. Main's standalone
workflow now covers its source dependencies on main, pull requests and
manual runs. That addition preserved the qualified 87-object image;
the separate 96-object runtime still requires its complete matrix and
callback-stack qualification.

## Qualified standalone HIA callback completion

The [ordinary completion component](docs/native-disk-init-callback-finish.md)
now has an independent completed main run at
`84d9f2833b1a9f72898c668914f0ad47a4a13c52`:
**1,216 unmodified calls plus 32 compiled normal-return controls = 1,248**.
Its complete frame and unaffected runtime state remain preserved.
The graph has one object, one ordinary ABI record, zero relocations and
capacity24; the standalone stack requirement remains **10,816/65,536**.

The [new main originals](validation/callback-finish-main-20261214/README.md)
retain the complete job log and exact receipt from run49293925220.
Independent saved-trace replay compares 838,684 payload bytes and
319,488 guard bytes and adds zero calls. The
[earlier source run](validation/callback-finish-20261214/README.md) and
[original artifact/dependency audit](validation/callback-finish-main-promotion-20261214/README.md)
remain separately attributed. Their calls are not added to this run.

At that source checkpoint, main retained its 87-object runtime. This host qualification
does not establish intermediate publication order, pointer provenance,
architectural syscall return or the later runtime98 image.
The new main archive identity is observed in both the API and uploader log;
its ZIP members have not been independently reread for this evidence.

## Qualified standalone brk and exec descriptor plans

Two independent source qualifications now have complete ordinary-host CI receipts.
The subsequent [main revalidation](validation/brk-exec-fd-main-20261214/README.md)
at `cc58073ab279f8ad483cfa2938867a76d5f2f04d` also passes:
**5,695 brk calls and 2,671 exec-FD calls**, each under its original fixed
standalone gates. These are separately attributed runs, not added coverage.

The original component inventory is:

| Component | Original graph and controls | Standalone stack requirement |
| --- | --- | --- |
| [brk plan/finish](validation/brk-plan-ci-20261214/README.md) | 5,657 original entries plus 38 compiled controls; 1 object / 2 ABI records / 0 relocations | 28,624 / 65,536 bytes |
| [exec FD prepare/validate](validation/exec-fd-plan-ci-20261214/README.md) | 2,635 original entries plus 26 caller controls and 10 normal provider fixtures; 2 objects / 4 ABI records / 1 relocation | 34,768 / 65,536 bytes |

The exact successful sources are `e7e0c2a0fbca21e73b52b8b4308770d018f88abd`
for brk and `876cfed1ab674a11cde9c1d4ffbdbb2b1f75fe5c` for exec FD.
The [brk integration](validation/brk-plan-ci-20261214/main-integration.json)
preserves all 164 existing dependency blobs and adds nine component files.
The [exec FD integration](validation/exec-fd-plan-ci-20261214/main-integration.json)
preserves all 165 existing host dependency blobs and adds six host-input files
plus the separately bound successful workflow. The complete original logs and
receipts are retained; source PASS is not an execution of this main integration.

The [brk component](docs/native-disk-init-brk-plan.md) validates private
plans and logical state transitions in a bounded 64-page profile. A zero backend
outcome is a trusted future-coordinator input, not a physical commit receipt.
The [exec FD component](docs/native-disk-init-exec-fd-plan.md) prepares and
revalidates private CLOEXEC/release state while preserving the live canonical
snapshot. Its 1,120 provider admissions are path classifications already within
the owner-call inventory, not additional instrumented entries.

Runtime integration of ELF-derived initial brk, physical heap ownership and
page publication, exec image/vector materialization and atomic replacement,
NONBLOCK-sidecar freshness, and default syscall 12/59 routing remain pending. Both campaigns have zero
physical backend, actual syscall, privileged-host and guest executions. The
fixed runtime and stack policies remain unchanged; full Linux acceptance is
**HOLD**, with no whole-system, syscall or source-family obligation closed.

## Qualified standalone HIA FS/GS planning

The [ordinary FS/GS planner](docs/native-disk-init-arch-prctl-plan.md) at
`a4f9ea36a1db58ed3b6886fc075da3bf2b9915e8` passes its complete
[CI campaign and strict receipt](validation/arch-prctl-plan-20261214/README.md):
**2,780 native calls**, comprising 558 planner and 2,222 validator entries.
The 1,664 freshness data controls are included in that total. The unchanged
one-object graph requires **26,608 of 65,536 standalone stack bytes**.

The [integration inventory](validation/arch-prctl-plan-20261214/main-integration.json)
binds all 179 source inputs: 164 existing main blobs are identical and 15
component files are added. The successful CI checked an empty root git status,
179 tracked source blobs and 183 artifact files. Its source qualification is
not relabeled as an execution of this integration commit.

This prepares and revalidates bounded SET/GET FS/GS decisions in private data.
Authoritative register snapshots, safe selector handling, task ownership,
owned GET copyout, hardware application and default syscall 158 remain pending.
There were no hardware, syscall or guest executions in this component campaign;
the campaign retains its historical 87-object runtime context, and full
Linux acceptance remains **HOLD**.

The separate [main FS/GS revalidation](validation/arch-prctl-plan-main-20261214/README.md)
at `cc58073ab279f8ad483cfa2938867a76d5f2f04d` passes the same
2,780-call campaign, 179 source inputs, 183 artifacts and strict clean-checkout
gate. Its original log is retained separately; this is no new hardware or
default-syscall qualification.

## Qualified pinned common-entry and linked-IO regression

At main `84d9f2833b1a9f72898c668914f0ad47a4a13c52`,
[run49293925210](validation/linux-vfs-combo-main-20261214/README.md)
completes the unchanged **six-case guest campaign** with the explicitly
selected pinned Linux7.3.4 reference: two positive PC/Q35 guests and four
existing detected controls. The positive totals are **142 raw captures,
38 native copy calls, 38 native Linux-IO calls and 142 high32-number calls**.
The worker and outer wrapper print one receipt twice; this is six guests.

The [reference configuration repair](docs/native-linux-vfs-combo-reference-fix-20261214.md)
preserves the original HIA target, ELF, expected results and controls.
The retained complete job log includes the successful reference/build and
campaign receipts. The archive API and upload log agree on artifact16754768818,
23,113,303 bytes and its SHA256. Independent ZIP-member readback remains
separate from the completed CI execution. This run does not qualify the
runtime96/97/98 full matrices or default-runtime execve59.

The [historical failure](validation/linux-vfs-combo-failure-20261214/README.md)
and its [downloaded original artifact](validation/linux-vfs-combo-artifact-read-20261214/README.md)
remain failed evidence at `c140549`. The precise internal SIGILL branch is
still unknown; the new configured run does not establish that old cause.
The [reference-only recovery](validation/linux-vfs-combo-reference-recovery-20261214/README.md)
also remains separately attributed.

## Default-runtime functional blockers

The [source-bound functional audit](validation/linux-functional-gap-audit-20261214/README.md)
identifies the next integration work: process-owned execve59, brk12 and
arch_prctl158, followed by process creation/wait, mutable filesystem
namespaces and socket readiness. Existing bounded providers and vector/FD
logic are retained as the starting point. A successful ordinary plan does
not establish a live process transition.

The [process lifecycle audit](docs/native-process-lifecycle-integration-audit.md)
binds 62 current repository files and three fixed Linux primary sources.
Default exit terminates the single task; parent-visible terminal events,
exclusive reaping, real block/wake and a compatible context-transfer contract
remain absent. The audit assigns no native or guest execution credit.

The [97-object candidate failure](validation/nonblock-runtime97-failure-20261214/README.md)
is retained as a completed failed run. Its first failure is the host model's
append assertion (`-28` versus expected `13`), not an observed guest return.
The separate 98-object candidate includes the fixture repair but still needs
its complete runtime matrix before promotion. The [initial selector CLI failure](validation/kernel-segments-cli-failure-20261214/README.md)
also remains recorded at its original source.

All **17 acceptance gates, 422 syscall-table rows and 659 source-family
obligations** remain within the complete Linux target. These inventories
are not completion percentages. Full Linux acceptance remains **HOLD**.

## Retained 86-object anonymous-init coordination checkpoint

The [completed checkpoint](docs/native-boot-coordination-86-20261213.md) at
`a6f491f` passes all **69 runtime Make targets**, the separate **9,762-call**
positional-provider gate and all three associated workflows. The new HIA
anonymous-init caller retains all 85 predecessor objects and the original
64-object VM dependency layer. Its host campaign passes 107 caller invocations
and 16 compiled controls; the image binding campaign rejects 71 changed inputs.

The exact 2,423,220-byte image retains the fixed boot-stack requirement of
65,056 within 65,536 bytes. The full default/read-only/process/timer/memory and
owned-buffer syscall regressions pass. The checkpoint includes the 137
structured observations, complete job log, archive identities and expiry.
Full Linux acceptance remains **HOLD**.

## Retained 86-object first-entry exception-stack capacity

The [independent IST1 proof](docs/native-disk-init-fault-stack.md) at
`660bfe4` rebuilt the 86-object image and passed all 32 static rejection
controls. The measured fatal path adds 2,608 bytes to the 176-byte entry frame.
The unchanged threefold margin plus 4,096-byte reserve requires **12,448 of
16,384 bytes**, leaving 3,936 bytes.

This is a conditional capacity proof for the first nonreentrant fault after
successful IDT/TR activation, with the documented traditional-delivery and
FRED/CET preconditions. Its campaign runs zero guests and does not establish
nested-fault recovery or later changed call graphs. Exact evidence and the full
job log are retained in the linked checkpoint.

## Qualified original 86-object syscall-exit stack baseline

The [independent static baseline](validation/syscall-exit-stack-baseline-20261214/README.md)
at `51f6c5200df262b68089681f12d9c1baaf7d31b5` rebuilds the
original 86-object image and passes **47 static rejection controls**.
Its measured callback/bridge maximum is **55,984 bytes**, requiring
**172,048 of the existing 262,144-byte syscall stack** under the unchanged
threefold margin plus 4,096-byte reserve. This receipt covers the original
assembly publication exit only, with zero guest or changed-image executions.
That original 86-object receipt does not qualify later HIA exits, ordinary
user return or IRQ/nested entry. The current main terminal-exit qualification
is recorded separately above.

The associated four accepted and forty rejected text fixtures qualify the
objdump-header repair. The 87-object checkpoint applied that minimal repair:
only the uniquely bound file header is excluded from
the unchanged instruction patterns. Raw disassembly and relocation checks
remain complete. The main workflow runs the text gate before native builds.

## Qualified standalone HIA SHA-256 compression

The [native compression provider](docs/native-sha256-compress.md) at `6269aa2`
passes **404 original native invocations and 28 compiled controls**. The campaign
compares 26 complete messages with hashlib and checks arbitrary initial chaining
states, complete roots, guards, shape refusal and saved trace replay.
Its one-object ordinary graph retains the capacity-24 gate and a measured
standalone stack requirement of 29,152 within 65,536 bytes.

[Exact logs and archive identities](validation/sha256-compress-20261213/README.md)
are committed. This component does not enter the qualified boot image; the
separate digest qualification is recorded below; streaming remains pending. No Linux crypto-interface, guest or whole-kernel acceptance is
inferred from this host result.

## Qualified standalone HIA SHA-256 digest

The [one-shot native digest](docs/native-sha256-digest.md) at `352df88`
passes **628 original caller entries and 36 compiled normal-return controls**.
The original compression graph accounts for 206 entries, and the controlled
provider graph accounts for 422; their counts remain separate. The campaign
observes 919 controlled imports, compares 180 complete digests with hashlib and
replays 12 actual-output boundaries. The two-object graph has three ABI records
and one relocation; its unchanged capacity-24 gate and full call graph require
**37,216 of 65,536 standalone stack bytes**.

This qualifies the host component and its original compression provider. It does
not enter the qualified boot image. Streaming state, Linux crypto interfaces,
guest behavior and whole-kernel acceptance retain separate requirements.

## Qualified standalone HIA exit publication

The [exit publisher](docs/native-disk-init-exit-publish.md) at `61f7884`
passes **238 original normal returns plus two existing publication-order
observations**. Its 22 compiled normal-return controls and three existing order
observations bring the total to 265 native entries, not 265 normal returns.
The one-object graph has one ABI record and no relocations; measured standalone
stack capacity is **10,432 of 65,536 bytes**.

Full logs, source identities and receipts retain both component checkpoints.
These standalone results do not qualify the historical 94/95/96-object runtime
candidates. The current 89-object main campaign above separately qualifies
terminal-exit publication and its stack composition. Complete ordinary
callback/IRET return and general Linux process exit remain open; full Linux
acceptance remains **HOLD**.

## Qualified standalone HIA callback observation

The [callback observer](docs/native-disk-init-callback-observe.md) at `649d8f5`
passes **1,330 original entries**: 1,326 normal returns and four existing
publication-order fault observations. Thirty-six compiled source variants add
36 normal returns and four existing order observations. The measured total is
**1,370 entries, 1,362 normal returns and eight order-fault observations**.
The one-object ordinary graph has one ABI record, no relocations and capacity
24; its standalone stack requirement is **10,864 of 65,536 bytes**.

Complete logs, source identities, raw receipts and artifact identities are
[retained](validation/callback-observe-20261214/README.md).
This host result establishes the observer's bounded publication contract.
Actual architectural entry, captured-frame and RSP provenance, physical root
ownership, callback stack, ordinary user return and runtime qualification
remain separate obligations for this component. The current main qualification
is recorded above.

## Qualified standalone HIA fault-record publication

The [ordinary supplied-buffer publisher](docs/native-disk-init-fault-publish.md)
at `c776f23d88373be175cdbe663cd79b9ac6ba2dc9` passes **446 original
entries**: 421 admitted-shape diagnostic returns and 25 shape refusals.
Its **32 compiled normal-return controls** bring the total to **478 native
entries**. The one-object graph has one ABI record, zero relocations and
the unchanged capacity 24; standalone required stack is **10,768 bytes**.

The [complete evidence](validation/fault-publish-20261214/README.md)
binds the source, original log, complete-root replay and artifact identities.
In that standalone campaign, actual architectural fault entries,
control-register reads, privileged host calls and guest executions are zero.
Those observations do not establish intermediate publication order or physical
provenance. First-entry fault-path and runtime integration are covered only by
the separately bound current main campaign above; general fault recovery and
nested entry remain unqualified.

## Qualified native boot-call compiler and standalone coordinators

The [released boot-call compiler](docs/native-hia-bootcall.md) at `29fdf8c`
reproduces four identical 891,325-byte native compiler generations and its
reviewed release lock. The 72-input source closure retains all 17 previous
compiler locks. Qualification passes 24 original arithmetic probe entries
and six compiled normal-return controls, 152 source refusals, 16 capacity cases,
73 metadata checks and 22 symbol-adaptation checks.

The [three coordinator host campaigns](validation/privileged-boot-coordinators-20261214/README.md)
at `2e51f4a` also pass using that released compiler:

| HIA coordinator | Original host calls | Compiled normal-return controls |
| --- | ---: | ---: |
| IDT/TSS activation | 932 | 34 |
| CR3/PIC activation | 1,116 | 38 |
| Stop-report publication | 3,418 | 41 |

The standalone sources, builders, complete host checks and exact observed
logs are retained with their source commits. Original privileged terminal
bodies are bound statically; host campaigns use controlled imports. Actual
privileged-terminal execution and guest execution in these campaigns remain
zero. Runtime ownership, hardware transitions, complete stack bounds and the
whole mixed image require their own evidence. The current main qualification
is recorded above; full Linux acceptance remains **HOLD**.

## Preserved validation artifacts

The [observed archive](validation/evidence-archive-observed-20261214/README.md)
retains six original successful-run ZIPs, totaling **1,115,179,398 bytes**,
plus their reviewed manifest in a GitHub draft release. Download byte counts
and SHA-256 digests were checked before upload; a separate API readback matched
all seven uploaded assets. The draft remains unpublished.

The retained scopes are the qualified 86-object runtime and QEMU, its
first-entry IST1 proof, SHA-256 compression, one-shot digest and exit publisher.
Archival adds no execution or whole-Linux acceptance credit. Newer candidate
and callback artifacts retain their own receipts. Full acceptance remains
**HOLD**. [CI execution scope](docs/ci-execution-scope.md) preserves the main
and pull-request gates while avoiding unrelated feature-branch campaigns.

## Retained 85-object coordination checkpoint

The [qualified checkpoint](docs/native-boot-coordination-20261213.md) at
`72b5abe` completes the full **67-target runtime regression** and the separate
positional-provider gate. All three associated GitHub workflows pass.
Initial stack, user-context and ELF-page coordination now execute through HIA
callers with their original complete providers and final-image bindings.

The three new host campaigns pass 127, 341 and 178 production calls, with
6, 8 and 14 compiled normal-return controls. Their runtime binding campaigns
reject 39, 44 and 62 changed inputs. The actual synchronous stack bound remains
20,320 bytes, requiring 65,056 of 65,536 reserved bytes under the unchanged policy.

Default writable and read-only disk campaigns each pass 12 boots and 308 actual
syscalls. The complete matrix also covers process lifecycle, timers, memory,
permission faults and retained owned-buffer VFS operations. The separate
positional-provider gate passes 9,762 calls. The checkpoint links the 705 MB
raw artifact, its expiry, exact image identity and the committed complete job log.
Full Linux acceptance remains **HOLD**.

## Retained 82-object init-file acquisition and ELF preparation

The [integrated exec-start coordinator](docs/disk-init-exec-start-runtime.md)
now sequences init-file acquisition and ELF preparation in HIA. Its
[runtime checkpoint](validation/disk-init-exec-start-runtime-summary.json)
passes **22 PC/Q35 boots on one 82-object image**: 12 default boots with
308 complete syscall returns and 10 init-file refusal boots with no user
returns. All 81 complete predecessor objects and 2,305,104 bytes remain
identical; the previously qualified coordinator is the only added object.

The frozen inventory contains 374 source/snapshot pairs. The actual image
passes 53 new binding controls, 32 and 7 retained predecessor controls, and
48 stack controls. Its synchronous stack bound is 20,320 bytes; the unchanged
policy requires 65,056 of 65,536 reserved bytes, leaving 480 bytes of margin.
Assembly retains argument transport, the success guard and the later boot
stages. General execve, scheduling and full Linux acceptance remain open.

## Retained descriptor CLOEXEC ioctl checkpoint

The [owned ioctl caller](docs/ioctl-cloexec.md) handles `FIOCLEX` and
`FIONCLEX` through the existing native HIA descriptor owner. Its
[runtime checkpoint](validation/owned-ioctl-cloexec/summary.json) at `853eedef` passed
**8 PC/Q35 boots and 344 completed syscall returns**, including 96 ioctl
returns, 64 CLOEXEC commands and 128 explicit descriptor-flag queries.
An independent reader replays every return and 144 actual Linux comparisons.

Only the caller object changes in the 81-object image. All 80 other complete
objects and 2,184,968 bytes match the saved predecessor originals; all 369
runtime source inputs and their snapshots are rehashed. The exact-image stack
requirement remains 64,192 of 65,536 reserved bytes. The closed-graph inventory
is derived from the verified native graph and rejects both stale variants.

Earlier temporary-host runs are historical observations whose unsaved raw
outputs were lost; they are excluded from the accepted fresh desktop count.
Prior standalone qualification is retained separately. General ioctl coverage,
O_NONBLOCK runtime adoption and exec-after-CLOEXEC qualification remain open.

## Retained standalone init-file startup coordinator

The [new native component](docs/disk-init-exec-start-component.md) coordinates
file acquisition and ELF preparation through the existing HIA providers.
Its accepted fresh host campaign passes **168 coordinator calls**: 54 with
real providers and 114 with controlled providers. All five original complete
objects remain identical inside the six-object graph. Independent replay
checks 715,950,144 complete-root bytes and 32,256 retained guard bytes.

The standalone export uses 20,312 bytes of stack. Its projected 20,320-byte
boot bound and 65,056-byte requirement are now checked against the integrated
image above. The 168 standalone calls remain separate retained evidence;
they add no new host execution credit to the runtime campaign.

## Retained native memory-admission and startup checkpoint

The [memory-admission coordinator](docs/native-disk-init-memory-admit-runtime.md)
now owns phase publication, the wrapping call counter, the boot-request copy
and complete 64-bit status forwarding in the default boot. Its
[runtime checkpoint](validation/native-disk-init-memory-admit-20261213/runtime.json)
at commit `9483689` passed **22 PC/Q35 boots and 924 completed syscall returns**
on its 81-object image. All 80 complete predecessor objects and 2,296,960 object
bytes remain identical; the new caller matches the previously qualified
standalone component. All 369 frozen functional inputs match the published
source. The exact-image stack proof still requires 64,192 of the reserved
65,536 bytes, and 32 new binding controls, seven predecessor-receipt controls
and 48 unchanged stack controls reject their altered inputs.

That checkpoint includes 10 memory boots with 616 returns and 12 baseline
boots with 308 returns. Failed setup and rebuild attempts contribute zero
guest credit. General memory management, reclamation, scheduling and SMP
remain open.

## Retained native memory-start checkpoint

The [memory-start coordinator](docs/native-disk-init-memory-start.md) owns
PMM initialization, the first six user-page allocations, provider ordering,
full-width status publication and wrapped diagnostic counters in the default
boot. The [runtime checkpoint](validation/native-disk-init-memory-start-20261213/runtime.json)
passes **22 fresh PC/Q35 boots and 924 completed syscall returns** on one
80-object image. All 79 complete predecessor objects remain byte-identical.
The exact-image stack proof still requires 64,192 of the reserved 65,536 bytes;
all 364 frozen runtime source inputs match the published source.

The 10-boot memory campaign covers 16/32/64/96 MiB success and 8 MiB refusal on
both PC and Q35. The 12-boot baseline adds loader/layout refusals and retained
file operations. Seven predecessor-receipt controls and 48 stack controls
reject their changed inputs. The prior **625 native coordinator calls** are
retained component evidence, with no extra host execution credit in this
runtime campaign. General memory management, reclamation and scheduling
remain open.

## Retained standalone memory-admission qualification

The [memory-admission component](docs/native-disk-init-memory-admit.md) has fresh
native qualification: **191 coordinator calls**, plus **51 separately counted
direct calls to the original provider**. HIA owns phase/count publication,
the request copy and complete u64 status forwarding. Its five-object graph
preserves all four original provider objects. Default-runtime integration
is qualified above. These prior host calls are retained component evidence;
the new runtime campaign adds no host execution credit.

## Retained ioctl and ELF checkpoints

The preceding [owned-ioctl checkpoint](validation/owned-ioctl-enotty-runtime-summary/README.md)
returns Linux ENOTTY for the selected unsupported ioctl controls while preserving
the original provider result and other EOPNOTSUPP uses. Its frozen 79-object
image passes **963 native caller cases and 16 PC/Q35 boots with 520 completed
returns**. Focused guests observe 52 ENOTTY returns; the retained positional
vector guests preserve 10 EOPNOTSUPP returns. All 78 other complete objects
are byte-identical. All 359 published runtime inputs, including the repaired
Make report lookup, match the freshly tested candidate.

The preceding [native ELF preparation checkpoint](validation/native-disk-init-exec-prepare-20261213/README.md)
moves metadata-load/layout sequencing, diagnostic mapping and admitted-entry
publication from boot assembly into HIA. One frozen **79-object image passes
20 PC/Q35 boots and 520 completed syscall returns**, with 208 native
coordinator calls. All 78 complete predecessor objects remain byte-identical;
the new hand-written HIA coordinator contributes 4,475 bytes of native text.
The build declares 359 source inputs. Its unchanged static stack policy requires
64,192 bytes within the existing 65,536-byte reservation. See the
[contract](docs/native-disk-init-exec-prepare.md) for exact views and boundaries.

The preceding [owned-page FIONREAD checkpoint](validation/owned-fionread-runtime-summary/README.md)
adds complete four-byte output admission to the native HIA syscall caller.
One frozen 78-object image passes **56 PC/Q35 boots and 1,692 completed syscall
returns**, alongside **3,317 native caller cases**. The focused cases include
output across noncontiguous pages and unchanged output on mapping/permission
refusal. All 77 other complete native objects remain byte-identical.
The [contract](docs/native-disk-init-owned-fionread.md) records the bounded
regular-file scope; the latest ioctl checkpoint closes the selected unknown-command errno difference.

The preceding init-file image has also passed the seven formerly outstanding
regression entry points: **28 fresh boots and 936 completed returns**.
The [retained-entry summary](validation/exec-fetch-retained-summary/README.md)
binds these executions to their original image and source commit. The two
campaigns use different images and retain separate counts and identities.
Full Linux acceptance remains **HOLD**.

The preceding [HIA init-file acquisition checkpoint](validation/exec-fetch-runtime/README.md)
moves `/bin/init` stat/read sequencing, request construction, file-size admission
and full-width result checks into `native_disk_init_exec_fetch`. The retained
native parser, ELF admission and user-entry owners keep their existing roles.
The new owner uses a 512-byte context: the original runtime observations plus
256 private bytes. It preserves the original phase and counter publication
boundaries, including failures before user entry.

One frozen **78-object image passes 30 PC/Q35 boots and 554 complete syscall
returns**: twelve default cases with 308 returns, ten acquisition-refusal cases,
and eight retained positional-vector-v2 cases with 246 returns. The native
host campaign passes 319 calls, separating 22 real-parser cases from 297
controlled-parser cases. All 77 predecessor objects, totaling 2,264,744 complete
object bytes, remain unchanged. The added object contains 9,308 native text
bytes; assembly boot text decreases from 4,790 to 4,666 bytes. These measurements
describe this bounded migration, not a Linux completion percentage.

The acquisition build declares 355 repository inputs, including previously omitted
binding predecessors and original qualification/read-stage inputs. Independent
readback finds all 347 repository input identities recorded by 41 build reports
inside that declaration, with matching hashes. Compiler qualification gates
remain unchanged. See the [acquisition contract](docs/native-disk-init-exec-fetch.md)
for the 65,536-byte file bound, failure publication and remaining assembly.
General `execve`, scheduling and full Linux compatibility remain pending.

The acquisition checkpoint retains its historical publication status. Its
complete original capsule has since been recovered and verified locally;
public disclosure of its raw snapshots remains pending separate approval.
The seven corrected entry points now have the separately identified fresh
executions above. The historical checkpoint is not rewritten to claim them.

The preceding [owned positional-vector-v2 checkpoint](validation/owned-piov2-runtime/README.md)
adds `preadv2` and `pwritev2` with per-call flags and full-width current-position
selection. The HIA caller retains the complete 1,024-entry vector import,
checks logical position overflow before flags, and reuses the original native
RWF file owners. Per-call APPEND/NOAPPEND preserve persistent descriptor flags;
explicit positions preserve the shared cursor. See the
[v2 contract](docs/native-disk-init-owned-piov2.md) for error order, sparse
fault effects and the retained 4,096-byte resident-file limit.

Its earlier frozen 77-object image passes **48 PC/Q35 boots and 1,480 complete syscall
returns**, including eight new v2 boots and all forty retained vector,
scalar, metadata, pathname and open regression boots. Six native host
campaigns pass 3,038 caller invocations with their documented planning/copy
doubles. The other 76 complete native objects remain byte-identical to the
arena predecessor. A [separate Linux reference](validation/owned-iovec-v2-linux-reference/README.md)
passes 212 host controls and 424 probes on the pinned PC/Q35 Linux kernel;
those reference executions do not execute HIA or remove resident capacity limits.

The preceding [disk-init arena checkpoint](validation/disk-init-arena/README.md)
moves writable kernel roots to `0x400000` and admits the final image only below
`0x5df000`, with separate DMA and device-context reservations above that guard.
The [resource profile](docs/disk-init-arena.md) derives eighteen HIA owners through
seventy exact integer-literal edits. Original compiler qualification inputs and
legacy terminal sources remain unchanged; every derivation reverses to its
complete pinned predecessor bytes.

Its frozen 77-object production image passes **54 PC/Q35 executions and 1,844
complete syscall returns**, covering writable and read-only media, physical
memory sizes and low-memory refusal, anonymous memory, protection, owned
usercopy and positional vectors. Four separate entry-fixture boots pass 196
native calls. Those fixture calls are not added to the syscall count. Direct
object comparison retains 61 complete objects and changes sixteen without
changing their lengths; the owned-vector caller is byte-for-byte unchanged.

The preceding [owned positional-vector checkpoint](validation/owned-piov-runtime/README.md)
adds `preadv` and `pwritev` on owned vector tables and buffers. The HIA caller
preserves the complete explicit offset, validates it before table access,
retains the shared file cursor and reuses the original positional file owners.
Its complete import and alias rules are shared with `readv` and `writev`.
The resident-file transfer remains bounded to 4,096 bytes. See the
[positional-vector contract](docs/native-disk-init-owned-piov.md).

Its earlier frozen 77-object image passes **40 PC/Q35 boots and 1,234 syscall returns**:
eight new positional-vector boots and 32 retained vector, scalar and metadata
regression boots. Five native host campaigns pass 1,666 caller invocations;
their planning/copy doubles are distinct from actual guest transport. The
[independent positional Linux reference](validation/owned-positional-iovec-linux-reference/README.md)
passes 139 raw controls on Linux 6.18.64 and 278 probes on the fixed Linux
7.3.4 PC/Q35 guests. Those reference probes do not execute HIA; the documented
Linux-only file-capacity counterexample remains outside the resident profile.

The preceding [owned-vector checkpoint](validation/owned-iovec-runtime/README.md)
adds `readv` and `writev` with up to 1,024 descriptors. Both the table and its
buffers may use legacy, initial process or admitted anonymous pages. The HIA
caller imports the complete table before payload effects, preserves aliasing
and Linux error order, and commits a completed prefix through the existing
native scalar file owners. The resident-file transfer remains bounded to
4,096 bytes. See the [vector contract](docs/native-disk-init-owned-iovec.md).

Its earlier frozen 77-object image passes **32 PC/Q35 boots and 1,010 syscall returns**:
eight new vector boots and 24 retained sequential, positional, fstat, stat,
pathname and open regression boots. Four native host campaigns pass 1,279
caller invocations; their bounded planning/copy doubles are separate from the
actual guest transport. The [independent Linux reference](validation/owned-iovec-linux-reference/README.md)
also passes 57 raw vector controls on Linux 6.18.64 and 114 probes across the
fixed Linux 7.3.4 PC/Q35 guests. Those reference probes do not execute HIA.

The preceding [owned-open checkpoint](validation/owned-open-runtime/README.md)
qualifies `open` and `openat` pathname input in the initial process pages and
bounded anonymous mappings. It reuses both original native open owners and
their descriptor, truncation, append and cursor policies. Its one 77-object
image passes eight PC/Q35 boots and 234 actual syscall returns: four new open
workloads and four pathname-metadata regression workloads. The native host
campaign also passes 270 calls, including 254 entries into the original open
owners. Physical copy in that host campaign uses doubles; the separate guest
campaigns execute the privileged transfer. See the
[open contract](docs/native-disk-init-owned-open.md) for its 64-byte capture
bound, restored private packet and preserved error order.

The preceding [owned-pathname checkpoint](validation/owned-path-runtime-20261212/README.md)
qualifies `stat`, `lstat` and `newfstatat` input and metadata output on its own
earlier 77-object image. Its 20 PC/Q35 boots complete 674 syscall returns,
including read/write, positional I/O and fstat regressions. The
[pathname contract](docs/native-disk-init-owned-path.md) defines NUL and
incomplete-prefix handling and full-width pointer checks. General pathname
traversal and fault recovery remain open.

The default build and every cache readback also enforce the
[exact-image synchronous boot-stack proof](docs/native-disk-init-boot-stack.md).
The 64 KiB boot reservation retains the proved 20,032-byte bound and the fixed
margin policy. The current HIA acquisition image ends at `0x4d2000`, leaving 1,101,824
bytes before the DMA guard. Earlier receipts below retain their original
image identities and do not supply execution credit for this newer image.

The separate [FIONREAD Linux reference](validation/owned-fionread-linux-reference/README.md)
records 269 host calls, 538 pinned PC/Q35 Linux calls and 33 calls into the
retained HIA arithmetic owner. Each Linux execution contains 137 fault controls
with zero observed output-byte changes. It establishes the measured four-byte
output contract; it does not yet qualify the owned-pointer adapter.

The default `make` target builds the
[standalone disk-init runtime](docs/disk-init-runtime.md). It admits the actual
Multiboot memory handoff, retains disjoint device and loader resources,
initializes a bounded native physical-page allocator, claims six pages for the
user stack, code and four data pages, reads
a 4 MiB ext2 snapshot, and enters the disk's `/bin/init` through native HIA ELF
and user-entry owners. Its resident VFS callback has no fixed test-call quota
or user completion interrupt. The default also runs
[continuous native PIT service](docs/native-disk-init-timer.md): IRQ0 enters
native HIA directly from CPL3, uses a dedicated stack, preserves the complete
integer frame and rearms the timer without a kernel IRQ quota. A composed HIA
frame owner now also routes bounded anonymous `mmap`, `mprotect` and `munmap`
through real PMM ownership and shadow-table publication. New pages are cleared;
permission changes retain their physical owners and contents. The supported
protection subset is NONE, read-only and read/write, always non-executable.
The ordinary frame also handles bounded pathname `stat`, `lstat` and
[newfstatat](docs/native-disk-init-newfstatat.md), including empty-path queries
through an existing descriptor. They share the resident metadata policy;
owned pathname input follows the bounded contract linked above.
Sequential `read` and `write` now have an
[owned-buffer frame route](docs/native-disk-init-usercopy-frame.md): an ordinary
ownership planner and a separately bound native terminal transfer up to 4 KiB
through the initial process pages or the bounded anonymous window, including
two independently owned physical frames. The original fixed-window route
remains available. `fstat` also uses owned pages for its 144-byte output: it
obtains metadata before pointer planning, preserves descriptor cursors and
returns `-EFAULT` after an admitted partial copy. The [owned-page positional I/O extension](docs/native-disk-init-owned-pio.md)
now routes bounded `pread64` and `pwrite64` through the same ownership planner
and physical terminal. It retains the full explicit offset and original count,
preserves shared file cursors and revalidates before committing a copied prefix.
The earlier [owned pathname-metadata output extension](docs/native-disk-init-owned-stat.md)
introduced `stat`, `lstat` and `newfstatat` output through owned process pages
with the original pathname-input window and metadata rules.
That 77-object owned-output image is linked and byte-verified. Its compiled caller
passes 582 instrumented invocations; the separate ordinary-provider campaign
passes 77,171 native calls, including 18,645 direct comparisons with the
original pathname-stat owner. The [remote CI receipt for this commit](validation/owned-memory-ci-d6badbd4/README.md)
now records actual guest qualification at `d6badbd4`: four positional-I/O boots
execute 150 syscalls and copy 26,408 bytes; four pathname-metadata-output boots
execute 146 syscalls, including 90 metadata calls, and copy 3,900 bytes.
Retained owned read/write, fstat, process and permission-enforcement suites
also pass. This evidence belongs to ELF32 SHA-256
`0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298`
with its original 256 KiB boot stack. It does not qualify a later image.
The source-bound build report remains `BUILT` with `runtime_qualified: false`;
the remote job provides separate runtime evidence. The newer bounded pathname
input is qualified above; arbitrary faultable usercopy remains open.
The [76-object positional native checkpoint](validation/owned-pio-native-20261212/README.md)
retains its original native traces and prepared workloads separately.
The preceding 73-object [fstat checkpoint](validation/owned-fstat-runtime-20261212/README.md) passes eighteen boots on one 73-object image: 414 actual syscalls, 408 returns and six expected process exits. It retains the prior owned read/write behavior and qualifies 144-byte fstat output, partial-copy errors and unchanged cursors.
The earlier 72-object [owned-buffer checkpoint](validation/owned-usercopy-runtime-20261212/README.md)
passes nineteen default-runtime boots with 604 actual syscalls and 598 returns,
including six expected process exits. Its four new PC/Q35 workloads copy
26,090 bytes through the owned-buffer path; separate terminal and host caller
controls are recorded independently.
The historical
[56-object PMM receipt](validation/native-disk-init-pmm-20261212.json) records
ten PC/Q35 boots across 8, 16, 32, 64 and 96 MiB of RAM. Eight boots initialize
the allocator and execute 616 syscall/return pairs with 2,912 actual CPL3 IRQs;
two 8 MiB boots refuse before PMM or device initialization. Resumed user loops
receive 73 further IRQs while the complete PMM state remains unchanged.

The [native PMM owner](docs/native-disk-init-pmm.md) discovers only the usable
subset of `[0xc01000, 0x4000000)`, excludes retained module extents and stages
the complete metadata before publishing its final receipt. Its 16 KiB boot
input, 12 KiB work root and 4 KiB metadata root are bound to the actual linked
image. Four real loader modules are preserved in the guest campaign; they
lie below the allocator window in that historical campaign. The current
[native user-memory claim](docs/native-disk-init-user-memory-claim.md) consumes
six independent pages and retains them for the entire boot. Paging v3 consumes
the original 256-byte receipt; unchanged native owners initialize the complete
stack, code and four data frames. Five supervisor writable, non-executable
aliases provide a contiguous loader destination over potentially noncontiguous
physical pages. Static code, data and stack backings are absent from the image.
After all five ELF fills, the [native retirement owner](docs/native-disk-init-loader-alias-retire.md)
clears those five temporary leaves and their shared high aliases, reloads the
same CR3 and publishes its receipt before stack initialization. The frames'
supervisor identity mappings remain; this does not establish global W^X or
free physical pages. The [historical 58-object retirement receipt](validation/native-disk-init-loader-alias-retire-20261212.json)
records 40 boots, 1,074 syscalls, 1,068 returns and 216 retained allocations
across 36 claiming boots, with zero frees. The 28 actual retirement calls
include 24 successes and four documented caller refusals. Its ten-boot PMM
matrix observes 2,949 CPL3 IRQs, including 74 resumed idle IRQs after retirement.

The historical [six-page user-memory receipt](validation/native-disk-init-user-memory-20261212.json)
records ten PC/Q35 PMM boots: eight successful claims allocate 48 pages, two
early memory refusals allocate none, and the programs complete 616 syscall/return
pairs with 3,072 actual CPL3 IRQs plus 76 further idle IRQs. Across ordinary,
process, stop-path and CR3-refusal regressions, the checkpoint totals 36 guest
executions, 1,074 syscalls and 1,068 returns; 32 boots retain 192 allocated pages
and free none. The [single-stack receipt](validation/native-disk-init-stack-claim-20261212.json)
retains its earlier one-page result separately. General memory ownership,
reclamation and concurrent allocation remain open.

The earlier [53-object timer receipt](validation/native-disk-init-timer-20261212.json)
retains its separate four-boot result: 308 syscall/return pairs, 1,447 IRQs
and 35 additional idle IRQs. Its accompanying ordinary and process results
remain evidence for that historical image; the PMM receipt records the later
integration and its own regressions.

This remains one process with a fixed ELF layout and bounded buffer windows;
general process, memory, filesystem, scheduling and Linux ABI completion stay
open. The [build guide](docs/build.md#build-the-standalone-disk-init-runtime)
reproduces all ten profiles and explains the verified revision cache.
`make foundation` preserves the original Core allocator-test image.

The default runtime's fixed ELF placement policy and initial stack request are
now authored in `src/disk_init_elf_layout.hepta`. The default HIA stack owner
supplies `argc = 1`, `argv[0] = "/bin/init"`, an empty environment and the
existing auxiliary vector; the guest campaigns read back the actual startup
argument. Its resident native frame
bridge also implements fixed init-process identity queries and bounded
`exit`/`exit_group`: native descriptor cleanup publishes an exit record and
the callback stops without returning to user mode. Address-space reclamation,
wait/reaping, multiple processes and complete Linux PID 1 exit semantics remain
open. See [native ELF placement](docs/native-disk-init-elf-layout.md) and
[bounded process termination](docs/disk-init-process.md) for the contracts and
separate host/guest qualification commands.

The default frame bridge also implements [native `fstat`](docs/native-vfs-fstat.md)
for its resident regular files. It publishes the complete x86-64 stat layout,
preserves shared file offsets and validates the entire canonical graph before
copying metadata. Six process boots cover 54 fstat requests among 150 actual
syscalls, with all 4,320 successful stat bytes independently compared. This
does not establish mounted-filesystem metadata or general faultable usercopy.

The [native paging owner](docs/native-disk-init-user-paging.md) also publishes
the fixed init address space after memory admission and the native six-page
claim. It validates all 3,072 bootstrap entries before changing seventeen
entries, including code/data/stack permissions, copy aliases and five supervisor
loader aliases. Its version-3 request includes the actual adjacent claim
receipt; all three old static backing slots are reserved zero. After successful
ELF fills, the separate retirement owner validates the complete post-paging
slab and clears only the five loader leaves. The boot graph remains inside
the unchanged gate24. Assembly retains the early supervisor identity map.
The [late CR3 reload](docs/native-disk-init-cr3-reload.md) now calls the native
HIA root owner; this bounded publication does not implement general
virtual memory or an atomic live mapping update.

Default boot now also uses [native descriptor construction](docs/native-disk-init-descriptor-tables.md)
and [native ELF page coordination](docs/native-disk-init-elf-pages.md).
HIA constructs all 256 IDT gates, the TSS and the late GDT fields, then owns
all five ELF plans, page targets and page fills. The ordinary graph stays at
32 objects. The current boot graph has eight objects inside unchanged gate24,
including [native initial user-context construction](docs/native-disk-init-user-context.md).
That owner validates an 80-byte version-2 physical request and the original
88-byte ELF and stack records before publishing the complete 192-byte GS descriptor and
user frame. [Native descriptor activation](docs/native-disk-init-activation.md)
reuses the unchanged HIA IDTR and task-register owners; inline assembly GS/frame
publication and `LIDT`/`LTR` are removed. The shared GS descriptor is 32 bytes,
preserving its SYSCALL prefix and adding IRQ callback/state words. The version-2
descriptor request is 2,128 bytes with an 80-byte header; vector 32 uses the
native IRQ target and its own TSS.RSP0 stack. The current composition has
73 native objects. It retains all 64 previous objects and adds seven unique
ordinary usercopy providers, one privileged copy terminal and one composed
owned-buffer caller. The added nine-object ordinary closure shares two
providers only after complete object-byte equality and retains gate24.
Twenty-five direct architecture call sites, every added native text byte and
all declared runtime inputs are bound to both ELF encodings. The VM and
owned-buffer callers keep their distinct metadata contracts and exact
privileged-import lists; no unified mixed-profile gate is claimed.

`src/disk_init_stop_report.hepta` now owns the stop-message strings, full-width
hexadecimal conversion and debug-port output. Assembly retains exception and
argument transport and the terminal halt. The retained historical
[50-object checkpoint](validation/native-disk-init-stop-report-20261212/README.md)
passes 38 actual default-runtime boots, including writable/read-only disks,
process exits, early CR3 refusals and CPL3 exceptions; it executes 766 syscalls
with 760 returns. A separate eighteen-boot campaign checks the reporter's
full-width conversion and IF refusal. `make test-native-stop-report` and
`make test-disk-init-stop-paths` reproduce its independent and exception tests.
The earlier [49-object PIC checkpoint](validation/native-disk-init-pic-mask-20261212/README.md)
retains its own twelve-boot disk/refusal qualification. Neither historical
image substitutes for current timer integration evidence. The current timer
scope is one BSP and user GS base zero; scheduling, nested IRQ/NMI, SMP,
extended CPU state and accurate timekeeping remain open. Dynamic timer
counter-overflow and stale-state refusals have not been exercised.

The earlier [44-object checkpoint](validation/native-disk-init-boot-owners-20261211/README.md)
passed 30 PC/Q35 boots over writable and read-only media, including 766 actual
syscalls and 760 returns. Those retained results compare complete descriptor
roots, page-coordination state and loaded program bytes for that exact image;
they do not substitute for the new context and activation integration tests.
Architecture mode entry, the early supervisor identity map, trap transport
and callback coordination still contain assembly.
Full Linux acceptance remains **HOLD**.


### Separate anonymous-VM component qualification

Two [native anonymous-VM policy components](docs/native-disk-init-anon-model.md)
now qualify ownership books and shadow tables for VA
`[0x40200000, 0x40240000)` and physical frame numbers
`[0xc01000, 0x4000000)`. Their separate two-object host campaign passes 962
native calls and 3,331,983 complete-buffer bytes, including six ordinary
lifetimes. They do not allocate or zero physical pages, authenticate PMM
ownership or publish live mappings. That earlier component checkpoint left
the 58-object default runtime unchanged. The later integrated `mmap`/`munmap`
qualification is recorded separately below, followed by the current bounded
non-executable `mprotect` integration.


### Separate anonymous-ownership reconciliation

A [read-only native ownership guard](docs/native-disk-init-anon-ownership.md)
now checks that complete PMM metadata equals the six retained initial frames
plus the unique anonymous-book owners. Its separate one-object host campaign
passes 924 native calls, comparing 26,937,155 complete-root bytes with all
three roots unchanged. Four authored ownership lifetimes retain the initial
six frames and reject inconsistent metadata/book snapshots. This component
performs no physical allocation, clearing, mapping or syscall operation.
The guard's component results remain separate from the later default-runtime
lifecycle qualification below.

### Exact VM privileged-call compiler profile

The [isolated VM-view profile](docs/native-hia-vm-views.md) now has a
reproducible native compiler and separate `.hia.vabi` contract. It admits
only the named page-publication and page-clearing privileged imports,
preserves ordinary borrowing and transitive effect checks, and keeps all
earlier toolchain locks unchanged. Qualification covers source refusals,
capacity boundaries, exact metadata, old-profile byte identity and native
argument transport with arithmetic-only terminal doubles. The corrected
terminal sources are statically bound. The
[reader repair and input refresh](docs/native-hia-vm-views-zero-readers.md)
qualifies aligned byte reads, packed metadata fields and complete 4096-byte
readonly capacities while preserving the compiler's executable bytes.
Hardware execution is covered by the separate default-runtime campaign below.

### Native anonymous-memory transaction component

The [current native transaction coordinator](docs/native-disk-init-mprotect.md)
composes the real PMM allocator, mapping policy, shadow builder and
ownership guard. Its current independent host campaign passes 532 native entry
calls, including 273 committed transactions, and compares 34,603,014 complete-root
bytes plus 102,144 canary bytes. Eight committed protection transactions return
`-ENOMEM` after publishing a valid prefix. Six ownership lifetimes end with
only the six initial frame owners.
The host link uses explicitly arithmetic-only publication and zero terminals;
it performs no physical allocation, clearing, live mapping or guest syscall.
The default-runtime evidence below is separate from these host calls.

### Preceding anonymous-memory lifecycle checkpoint

The [64-object default runtime](docs/native-disk-init-anon-runtime.md) now
implements anonymous private RW/NX `mmap` and `munmap` in the fixed 64-page
window `[0x40200000,0x40240000)`. HIA privately stages allocation and ownership,
clears new pages, constructs the inactive table and publishes it before
committing official metadata. Unmap retires mappings and reloads the same CR3
before released frames become available in the official allocator state.
The original six user frames remain retained.

The [preceding r5 execution receipt](validation/native-disk-init-anon-runtime-20261212.json)
binds ELF32 SHA-256
`a4d5842e5baaffa0f3c6e95159a9ea36eb078611d9536cc71550d5a3c54d7498`,
1,898,384 bytes, with kernel end `0x3a5000`. Four normal disk-loaded programs
on PC/Q35 complete 132 syscall/return pairs, including 56 mmap and 42 munmap
calls. Actual user records verify 808 complete zeroed pages, 808 complete
pattern writes and 1,126 complete pattern checks. An independent ownership
model binds 808 allocation/release events and predicts 552 dirty-page reuses;
these are not individually instrumented allocator-call counts. All four boots
finish with empty anonymous ownership and exactly the original six PMM owners.

That checkpoint's regression set passes 56 boots, 1,514 syscalls and 1,508
returns. Six process exits intentionally do not return. Forty-eight boots use
the canonical image; eight statically compiled caller-refusal variants retain
the same 64 native objects. The ten-boot PMM/IRQ matrix records 3,108 CPL3 IRQs
and 74 further idle IRQs. A separate Make/cache check reuses the selected
revision and preserves both images and the report byte for byte.

This remains an exclusive single-BSP implementation with IF clear during VM
transactions. The resident VFS still accepts only its fixed copy window;
general usercopy, executable or general mprotect, brk, file mappings, address-space replacement,
process creation, concurrent unmap and SMP remain open. The page-table and
metadata observations cover final states; they do not independently trace
every internal allocation or compare private transaction scratch. Full Linux
acceptance remains **HOLD**.

### Current default permission changes

The [current mprotect receipt](validation/native-disk-init-mprotect-20261212.json)
binds the default image to ELF32 SHA-256
`7b4e68daa40e211c6c485810123499ffbff305a5824ff4d00bcb4c7f52c1d7a5`,
1,902,480 bytes, with kernel end `0x3a6000`. The image still has 64 native
objects and nine compiler profiles. All 63 preceding provider objects remain
byte-identical; the composed HIA frame routes syscall numbers 9, 10 and 11.

`mprotect` accepts protections 0, 1, 2 and 3 within the existing 64-page
anonymous window. NONE retains an owned nonpresent leaf; read-only and
read/write remain NX. Protection 2 uses the same x86 permissions as 3.
The transaction compares complete ownership metadata, retains every physical
owner, and performs no allocation, release or zero operation. A positive
owned prefix is published before returning `-ENOMEM` for a following hole or
window end. An empty prefix or an admission error publishes nothing.

Four actual PC/Q35 boots complete 140 syscall/return pairs, including 84
protection requests. Independent request-history models bind 56 protection
commits over 316 selected pages, including 14 committed-prefix errors.
Actual user records check 426 whole zero pages, 494 full-page pattern writes
and 680 pattern comparisons. The programs end with no anonymous owners;
complete final state and both page tables are compared, including exact
retained A/D history on owned NONE leaves.

The final same-image campaign totals **60 boots, 1,654 syscall captures and
1,648 returns**. Six process exits intentionally do not return. Fifty-two
boots use the canonical image; eight caller-refusal variants retain its
64 native objects. The PMM regression records 2,909 CPL3 IRQs and 71 additional
idle IRQs. The selected Make build is reused with byte-identical images and
report, without another build or guest execution.

This qualifies the finite non-executable protection lifecycle. These four
protection boots do not execute a deliberate permission fault or trace every
intermediate kernel root. Executable mappings, general VMAs, arbitrary user
buffers, process replacement and concurrency remain open. The
[complete contract](docs/native-disk-init-mprotect.md) separates actual records,
model counts, host evidence and the remaining boundaries. Full Linux
acceptance remains **HOLD**.

### Permission-fault enforcement and live-owner snapshots

The separate [permission-fault qualification](docs/native-disk-init-mprotect-faults.md)
now observes four actual faults on that same unchanged image: PC and Q35 each
reject a write to an anonymous RO page with page-fault error 7 and a read from
an owned NONE page with error 4. Exact fault addresses, registers, IST frames,
stop records and all nine retained physical page contents are compared.
The read-only observer derives and checks the complete six-initial-plus-three-
anonymous ownership set without replacing the actual allocator metadata.

This new increment records **20 additional boots and 456 syscall/return
pairs**: four fault boots with eight pairs, plus 16 default-observer regression
boots with 448 pairs. The preceding 60-boot campaign is not counted again.
An independent saved-evidence replay checks all 938 fault artifacts without
another guest execution. The [receipt](validation/native-disk-init-mprotect-faults-20261212.json)
keeps these measured results separate from modeled allocator event counts.
The existing fail-stop path remains terminal; fault recovery, signal delivery,
syscall restart and general faultable usercopy remain open.

### Ordinary planning for process-owned user buffers

The [native HIA user-copy planner](docs/native-disk-init-usercopy-plan.md)
now produces a complete 192-byte plan from an admitted request and a stable
serialized ownership snapshot. It resolves initial code/stack/data pages and
the 64 anonymous slots, stops at the first hole or denied permission, and
describes at most two physical owners for a count of at most 4,096 bytes.
The planner operates on ordinary byte arrays and copies no user data.

The unchanged ordinary native gate admits its two-object graph. The separate
[host qualification](validation/native-disk-init-usercopy-plan-20261212.json)
passes 834 native calls with 54,792,195 complete-root bytes and 160,128 canary
bytes compared. All 205 refusals preserve the complete output; successful
cases include 108 partial prefixes and 250 two-segment plans. Read-only inputs
remain unchanged. These results qualify the bounded ordinary component;
the current production image, fixed VFS copy window and transport behavior
are unchanged. Actual user-memory copying and runtime integration remain open.

### Ordinary pathname metadata queries

The [bounded pathname-stat component](docs/native-vfs-path-stat.md) implements
saved-request `stat` and `lstat` over the two resident files. It resolves the
existing namespace and publishes the same complete 144-byte metadata format
as fstat. No descriptor allocation, cursor change, reference-count change or
generation reservation is performed; pathname/output overlap is admitted
after all lookup reads finish.

The separate [component receipt](validation/native-vfs-path-stat-20261212.json)
records 18,671 ordinary native calls, including 18,525 publications and 146
refusals. Complete-root comparison covers 249,118,914 bytes and 3,584,832
canary bytes; every refusal preserves all roots. The campaign includes both
inodes and operations at every size from 0 through 4096 and all 256 FD
occupancy masks. That earlier one-object campaign left the production route
unchanged; its host results remain separate from the subsequent runtime tests.

The [earlier runtime attachment](docs/native-disk-init-path-stat.md) connected
actual syscalls 4/6 through the ordinary HIA frame. That image retained 64
native objects and changed only unlinked object 26; the unlinked VM caller
and nine compiler identities remained unchanged. Its frame host campaign
passed 869 native entries with 15,614,192 complete-root bytes compared.
Four focused PC/Q35 boots passed 118 captures and 116 returns, including
54 pathname queries and
42 complete stat/fstat records. Existing ordinary, process and mprotect
regressions add 22 fresh boots, giving 26 boots and 716 captures/708 returns
on this exact image. The [runtime receipt](validation/native-disk-init-path-stat-20261212.json)
separates these executions and their observation limits. General path
traversal, symbolic links, statx, original ext2 metadata and arbitrary
user-memory transport remain unqualified. The subsequent newfstatat attachment
is recorded below. Full Linux remains **HOLD**.

### Standalone newfstatat metadata

The [ordinary newfstatat component](docs/native-vfs-newfstatat.md) accepts
saved syscall-262 requests over the existing 224/4096/9024-byte views. It
supports bounded named lookup and `AT_EMPTY_PATH` queries through an existing
resident regular-file FD. Normal requests accept all 32 combinations of the
documented flags; an empty pathname with a nonnegative FD follows the pinned
Linux fast path and skips the normal flags mask. The complete 144-byte output
uses the retained fstat policy without changing descriptors or graph state.

The [standalone receipt](validation/native-vfs-newfstatat-20261212.json) records
10,640 actual ordinary native calls: 5,722 publications and 4,918 refusals
preserving all roots. It compares 141,953,250 complete-root bytes and
2,042,880 canary bytes. Successful calls comprise 4,536 empty-FD queries and
1,186 named queries. Complete observed roots are retained in a deduplicated
trace; pure preflight, same-oracle replay and record-consistency review add
zero native executions. The unchanged compiler admits one object, one ABI
record and zero external call relocations.

That standalone checkpoint did not attach syscall 262: it left the preceding
223 runtime inputs and 64-object image unchanged. Its component evidence
remains separate from the runtime qualification below.

The [2026-12-21 leading-slash checkpoint](validation/native-vfs-newfstatat-leading-slashes-20261221/README.md)
updates only `nfat_path_resolve` to normalize repeated leading slashes within
the original 64-byte capture bound. Its fresh native component campaign passes
**10,864 calls: 5,868 publications and 4,996 refusals** with complete root and
canary comparison. The other 25 component functions remain byte-identical.
The separately rebuilt `1a5da05` runtime now passes four PC/Q35 boots,
188 actual entries and 186 completed returns, including 106 newfstatat calls.
It compares all 84 successful 144-byte stat records. This fixed-window guest
evidence is distinct from the 10,864 ordinary calls and from the historical
runtime receipt below; arbitrary owned-usercopy and directory objects remain
unqualified.

### Native newfstatat in the disk runtime

The [new runtime attachment](docs/native-disk-init-newfstatat.md) routes actual
syscall 262 through the existing ordinary frame and fixed user window. It
preserves all existing metadata routes and uses the complete qualified
newfstatat body without a new privileged capability or user-copy path.
The 64-object composition changes only unlinked object 26; unlinked VM object 63,
the boot object and all nine compilers remain equal. Linked spans 26 and 63
do change. The final ordinary graph remains 32 objects/70 records/47 calls,
with 229 runtime inputs and a 72-function, 109,190-byte frame text section.

The [runtime receipt](validation/native-disk-init-newfstatat-20261212.json)
records 2,182 native frame calls and 39,206,176 complete-root bytes compared.
The final current-input guest matrix passes **30 boots, 890 captures and
880 returns**. Four focused PC/Q35 boots contribute 92 newfstatat requests
and 74 complete successful metadata records across newfstatat/stat/lstat/fstat.
The other 26 boots retain ordinary, process, mprotect and pathname coverage.

The history retains an earlier four-boot focused PASS and one failed pathname
boot whose old unsupported-number probe still used 262. The kernel's valid
success made that expectation obsolete. A test-only change to unsupported
number 9999 preserved every assertion; both affected four-boot campaigns then
passed with current inputs and the same image. All attempts in this increment
total 35 boots, 1,094 captures and 1,082 returns, including that retained failure.
No remote CI completion or whole-Linux completion is claimed. General
directory/symlink traversal, arbitrary user buffers and full Linux behavior
remain open; full acceptance remains **HOLD**.

## Implemented

- `src/kernel.hepta`: typed HIA Core v8 source, compiled directly to x86-64 by the
  pinned native HIA compiler. It implements initialization, physically aligned
  frame allocation, release, free-count queries, reserved-prefix protection and
  explicit failure results. There is no C allocator or hosted fallback.
- `src/e820_region.hepta`: an independently compiled native HIA validator for
  a proposed page arena against a supplied, canonicalized E820 map. It checks
  each entry, rejects overlapping enabled non-RAM regions, and never modifies
  the map. The QEMU boot bridge invokes it against actual loader-supplied E820
  records, but firmware provenance remains unverified.
- `src/arena_router.hepta`: a separately compiled native HIA component that
  verifies non-overlapping physical arenas and routes exact page ranges to
  their non-reserved region. Its native object runs on QEMU after E820
  admission. `src/pmm_multi_arena.hepta` adds persistent bitmap allocation
  ownership across up to 32 disjoint arenas.
- `src/multiboot_mmap.hepta` and `src/pmm_multi_init.hepta`: native parsing of
  raw, variable-length Multiboot map records and reservation-aware allocator
  initialization. The runtime memory fixture feeds actual loader bytes into
  these objects, then allocates, reads, writes and recycles physical pages.
- `arch/x86_64/boot.S`: an explicitly **non-HIA** Multiboot/long-mode bootstrap and
  independent boot-test observer. Older fixtures retain their bounded memory
  map transport. Qualified native kernel-profile modules now perform PIC/PIT
  programming, IDT activation, TSS activation and live CR3 switching. Initial
  CPU mode transitions, transport and observation still include assembly.
- Independent tests: set-model traces, exact bounds and read-only guard pages,
  two QEMU machine configurations, actual physical-page readback, native
  E820 admission, bounded multi-arena routing, and broken-HIA negative controls.
- `src/vfs_fd_fcntl.hepta`: one native operation for `F_DUPFD`, `F_GETFD`,
  `F_SETFD` and `F_DUPFD_CLOEXEC`. Duplicate publication initializes the new
  descriptor's generation-bound flags, including reuse after native close.
  The host comparator issues real Linux raw syscalls and checks shared file
  offsets and independent descriptor flags.
- The integrated guest line includes real PIT-driven A/B/A address-space
  switching, native FD routing, native RAM-file reads and native pre/post
  snapshots. Guest close and descriptor replacement fixtures exercise actual
  CPL3 SYSCALL/SYSRETQ and observe shared backing lifetime and cursor behavior.
- Variable-length guest `read`/`write` and `pread64`/`pwrite64` stage and validate
  user-memory and file-state updates before publication. The positional calls
  use the actual fourth syscall argument in R10 and preserve shared cursors.
  Their bounded one-page policy and Linux comparisons are documented separately.
- Native networking includes stream checksums, IPv4/IPv6 packet admission,
  ICMPv6 echo and bounded TCP receive/send/ACK state transformations. The
  independent suites cover supplied packet buffers and persistent bounded
  state. Native e1000 queues now drive actual emulated RX/TX DMA and a Core
  Ethernet echo helper; an external socket peer compares every reply byte.
  A fixed owned-address ICMPv6 path composes native Ethernet admission,
  the original IPv6 echo body and native Ethernet replies over independent
  RX/TX indices. Malformed packets are dropped and subsequent exact replies
  confirm recovery across ring wraps. General protocols and guest socket
  routing remain open.
- Canonical file operations now include bounded existing-path `openat` with
  `O_TRUNC`, bounded multi-vector `argv`/`envp` in actual file-backed `execve`,
  old-code removal, three-publication A/B/A repeated exec and qualified native
  full integer-register user return. The open path preserves the pinned Linux
  7.3.4 capacity-before-name-error order and records older-host differences.
  Fresh builds of that exact Linux baseline now confirm the ordering in PC
  and Q35 reference guests; the older-host differences remain recorded.
- Native IPv6 UDP joins ARP, IPv4 UDP/ICMP Echo, IPv6 ICMP Echo and NDP in one
  six-protocol e1000 endpoint. Packet bytes, checksums, refusals, independent
  queue wraps and discovered PCI layouts have retained device evidence.
- A bounded native TCP6 owner now performs passive handshake, ACK-driven echo
  and close over actual e1000 DMA. One 640-byte record retains the connection
  tuple, sequence state and a 512-byte queue. The host and PC/Q35 campaigns
  compare complete state and exact wire bytes, including eight compiled
  controls. This original profile is ACK driven; automatic recovery is
  qualified separately below. The guest socket ABI remains open.
- One native HIA entry now combines that TCP6 owner with all six stateless
  Ethernet protocols. Stateless replies preserve queued TCP bytes across all
  five connection states; complete mixed-traffic state and wire observations
  cover both QEMU boards and eleven compiled controls. The original public
  stateless entry retains its existing auxiliary-buffer contract.
- Real PIC/PIT IRQ0 enters the RF-preserving native HIA capture/return path
  directly. Its HIA dispatcher checks controller ownership, copies the full
  frame, acknowledges IRQ0 and rearms the timer under a bounded single-BSP
  contract. Bootstrap, page-fault capture and unadopted syscall configurations
  still contain assembly.
- Actual e1000 legacy INTx enters the native RF-preserving handler and HIA
  completion/EOI state machine. A sleeping worker submits and releases native
  descriptors with one external frame in flight; malformed traffic and ring
  wraps retain exact recovery evidence. A new phase-masked HIA path handles
  combined RX/TX causes and bounded real-DMA bursts across the ring. PC/Q35
  tests pass both unpaced Linux socket counterparts and sixteen directed
  burst/control runs. Shared IRQs and arbitrary queue pressure remain open.
- The seven-protocol TCP6 endpoint now also runs through the real legacy-INTx
  worker. Native queue publication, hardware RX/TX completion and EOI are
  checked against complete TCP state and external replies. The qualified
  one-frame-at-a-time path distinguishes consumed-without-output from refusal.
- A native TCP6 retransmission owner now maintains conservative deadlines,
  rebuilds exact SYN/data/FIN frames and binds transmit completion to the
  original submission generation and sequence interval. Its 15,114-call native
  campaign and independent stale-completion review pass. A separate real-PIT
  and polling-e1000 composition also passes automatic retransmission and
  partial-ACK recovery on PC/Q35, with bounded clock-rearm controls. Four actual
  Linux socket pairs now recover controlled SYN, data and FIN losses with six
  attributable native timeouts, original submission tickets and real DMA DD.
  A native read-only selector separates tracked TCP output from NDP and pure
  ACK completion. General transport, timer-plus-NIC-INTx service and Hepta
  socket syscalls remain open.
- A separate native HIA SYSCALL profile now captures raw CPL3 entry directly
  through LSTAR, switches from user GS to its dedicated kernel descriptor,
  preserves the full integer frame and returns through native IRET. Original
  and integration campaigns each retain 210 actual guest runs. A subsequent
  canonical VFS composition now points LSTAR directly at that native export:
  six existing guest profiles and their controls pass 130 PC/Q35 executions.
  HIA installs the GS descriptor, adapts the complete integer frame and
  publishes the syscall result before native return. A subsequent HIA entry
  also decodes and coordinates lseek/F_GETFD, including full-width result
  selection, in six canonical guest profiles. Dup/close now also use one closed
  HIA call for graph admission, planning, descriptor/OFD publication and result
  selection. Thirty real guest runs qualify that composition, and its active
  link omits the old standalone dup/close backends. Those earlier fixtures
  retain assembly coordination for other VFS paths; the later unified routing
  profile is described below. Mixed IRQ/NMI handling and general context
  ownership remain open.
  The documented direct-CLD emulator limitation is preserved.
- Native F_SETFD now decodes captured registers and updates the addressed
  descriptor flag while preserving the complete inherited scalar owner.
  Real PC/Q35 raw-SYSCALL workloads and file-backed exec verify set/clear,
  alias independence, failed-exec preservation and successful CLOEXEC effects.
  A subsequent canonical eight-descriptor owner handles F_DUPFD and
  F_DUPFD_CLOEXEC in one native call, including minimum selection, descriptor
  flags and shared-OFD publication. Its independent exec campaign checks the
  resulting CLOEXEC and surviving-alias effects.
- Native raw SYSCALL capture now also runs through actual file exec and
  alpha/beta/alpha reexec in a separate qualified fixture. A HIA constructor
  selects the published image's complete return frame while preserving the
  original capture. Twenty positive PC/Q35 runs observe 44 real publications;
  eight controls bind exact user faults after deliberately incorrect returns.
  The original unsupported-combination guard remains intact. This composition
  uses the published F_SETFD/lifecycle entries; the new F_DUPFD owner retains
  its separate execution profile.
- A separate native HIA page-fault entry now captures actual CPL3 faults and
  resumes the original load/store after bounded two-page demand-zero mapping.
  Its independent compiler lock, full raw frames, original VM publisher and
  selected-frame return are retained with 30 normal/refusal checks and 16
  detected compiler controls. The completed PFE02 campaign records all four
  paging levels and attributes two retained reserved-PTE architectural failures
  to the exact pinned QEMU source's missing present bit. The original error-13
  oracle and HIA guard remain intact. A
  [separately locked corrected QEMU profile](docs/native-pf-rsvd-runtime.md)
  now passes the original error-13 check on both boards in a 50-run campaign,
  while retaining same-build unpatched failures. General paging, signals and
  nested entry remain open.
- Canonical read/write now also route descriptors, admit the fixed user window,
  validate the graph, copy bytes and publish inode/shared-cursor changes in one
  native HIA call. Two positive raw-SYSCALL guests observe 60 complete I/O calls;
  eight compiled guest controls detect specific result/state failures. Host
  qualification includes 3514 full-state comparisons and 432 actual Linux I/O
  comparisons. Executable-pin composition and arbitrary faultable user copying
  remain separate requirements.
- A separate native openat owner now captures the pathname, validates the dynamic
  namespace and canonical graph, selects the lowest FD/OFD, enforces the optional
  executable pin and publishes O_TRUNC/allocation in one call. Six basic raw
  SYSCALL workloads and actual exec/reexec qualify 450 positive openat calls,
  including 76 ETXTBSY results, with 12 additional controlled guest failures.
  That original fixture retains assembly packet copying and outer dispatch.
  The later unified profile below composes native packet construction, I/O and
  openat before and after actual exec.
- Bounded two-CPU fixtures execute native IRQ ownership, writer leases, page
  ownership, alias and local/remote translation controls. Their fixed contracts
  do not yet provide general kernel SMP ownership or scheduling.
- A separate ordinary-user-space HIA compiler profile now supports typed scalar
  imports, compiler-emitted ELF relocations and a native HIA prelink gate.
  Actual compiled HIA callers invoke functions in other objects. Four identical
  native compiler generations, precise interface/ELF refusals, complete linked
  code checks and unchanged recorded Core outputs are retained. A separate
  [borrowed-view profile](docs/native-hia-borrowed-link.md) now admits synchronous
  read-only and mutable views across objects, with exact signature/effect and
  ELF admission. Its transport requires valid, disjoint external buffers;
  general ownership remains a separate requirement. Checked subviews and their
  bounded VFS adoption are qualified below.
- A fixed upstream source/ABI ledger and a full-acceptance command that continues
  to report `HOLD` while any required implementation or evidence is missing.

A separate 9024-byte execution-pin I/O profile now also passes actual file-exec
guest qualification on PC/Q35: 12 runs cover normal execution, strict canary
refusal, malformed pins, active writers and compiled incorrect HIA controls.
The two normal guests execute 142 raw captures and 26 native I/O calls while
preserving every pin byte. Its host campaign was also rerun successfully:
3195 full-state cases, 30 protected-memory calls, 11 compiled controls and 432
Linux I/O comparisons. The earlier failed fixture remains retained separately.
See [native execution-pin I/O after actual exec](docs/native-vfs-exec-io-syscalls.md).
A later [sequential-I/O audit](docs/native-vfs-io-error-order-audit.md) records
numerical-address and shared-cursor error-order gaps outside that campaign's
input set. The [v2 owner](docs/native-vfs-exec-io-v2-syscalls.md) now fixes both:
all 76 historical Linux comparisons agree, alongside 32 additional crossed
boundaries, complete host-state checks and 30 actual-exec guest runs. The
original failing evidence remains preserved with its original source bytes.

The positional owner now also runs after actual exec: 18 PC/Q35 runs qualify
native `pread64`/`pwrite64`, R10 offsets, preserved shared cursors, append and
sparse writes. Its host campaign passes 6447 full-state cases, 3752 additional
model comparisons, 18 protected-memory checks, 13 distinct compiled controls
and 2160 actual Linux comparisons. Numerical user-range checks preserve Linux's
descriptor/address/offset error precedence. See
[native positional I/O with an executable pin](docs/native-vfs-exec-pio-syscalls.md)
for the fixed-window contract and preserved development failures.

The [combined openat/positional guest](docs/native-vfs-exec-open-pio-syscalls.md)
now carries actual native openat publications into native pread64/pwrite64
before and after file-backed exec. Six PC/Q35 runs qualify complete shared
state, append propagation and two distinct compiled controls. Its dedicated
Make target also runs in the positional-I/O workflow.
Its six-case joint campaign was rerun after the v2 sequential closure was
embedded in the positional owner; all normal and controlled outcomes passed.

The [native ftruncate owner](docs/native-vfs-truncate-syscalls.md) now coordinates
the saved request, complete canonical graph, optional executable pin and direct
resize in one native call. Host qualification passes 2326 complete-state calls,
648 original-owner comparisons, 546 real Linux calls, 35 protected-memory calls
and 16 compiled controls. Twenty-two PC/Q35 processes enter the actual file
executable; the positive pair observes 28 native truncations, 26 after exec.
The same static ELF executes on Linux. This closes the bounded truncate bridge;
general filesystem, process ownership and full Linux obligations remain open.

## Current bounded VFS composition

The [common Linux entry snapshot](docs/native-linux-vfs-entry.md) preserves
the original raw160 capture and constructs canonical saved128 using the signed
low 32 bits of RAX. The [combined I/O guest](docs/native-linux-vfs-combo.md)
and later unified guests carry that snapshot through actual file-backed exec.
The [object snapshot contract](docs/native-vfs-linked-io.md#immutable-objects-between-admission-and-linking)
binds compiler-output hashes to immutable memfd bytes shared by native
admission and linking, with complete relocated and loaded text checks.

The separately locked [checked-subview compiler](docs/native-hia-checked-subviews.md)
lets the unified router derive exact provider views from three disjoint roots
of **224 / 4192 / 9024 bytes**. The new
[vector composition](docs/native-linux-vfs-iovec-dispatch.md) also accepts an
exact **33264-byte arena**. The [current positional-vector entry](docs/native-linux-vfs-preadv-dispatch.md) also accepts exactly **33272 bytes**; both preserve the original 4192-byte prefix. Its
[separately locked disjoint-view compiler](docs/native-hia-static-disjoint-views.md)
proves literal sibling ranges while preserving root and parent identity.
Parent access resumes only after each loan ends.
The public result is the complete 64-bit syscall value, separate from a
provider's transport status. Existing owner bodies and compiler locks retain
their contracts.

| Qualified composition | Scope and evidence |
| --- | --- |
| [Current preadv/pwritev common entry](docs/native-linux-vfs-preadv-dispatch.md) | 20 objects, 44 ABI records, 28 relocations; 17151 complete recorded calls, 45 protected calls and 9 compiled controls; both complete prior host suites pass |
| [Positional vectors after actual exec](docs/native-vfs-preadv-guest.md) | Original and main Make campaigns each execute 6 PC/Q35 runs; production pair has 146 raw captures, 132 common routes, 46 positional and 4 sequential vector calls; identical 3821-byte Linux ELF |
| [Existing guests with the positional bundle](validation/native-vfs-existing-common-preadv-20261209/README.md) | Write-user, replacement and old vector matrices: 22 PC/Q35 runs, 6 production passes, 14 detected controls and 2 refusals; 262 exact frozen inputs |
| [Earlier native readv/writev common entry](docs/native-linux-vfs-iovec-dispatch.md) | 18 objects, 37 ABI records, 21 relocations; 890 vector calls, 4216 old calls with extended storage, 23 persistent mixed calls, 14 shape cases, 9 protected calls and 3 new returning controls; complete prior host suite also passes |
| [Native vector I/O after actual exec](docs/native-vfs-iovec-guest.md) | 20-object production guest; original and main Make campaigns each execute 6 PC/Q35 runs with 146 positive raw captures, 132 common routes and 40 vector calls; identical 3829-byte Linux ELF; precise wrong-result and half-scatter controls |
| [Existing guests with the vector bundle](validation/native-vfs-existing-common-iovec-20261209/README.md) | Eight unchanged case matrices: 48 PC/Q35 runs, 16 production passes, 26 detected controls and 6 refusals; all 260 transitive inputs match; original archives retained |
| [Native preadv/pwritev composition](docs/native-vfs-preadv-composition.md) | Separate five-object native composition; original and main Make campaigns each pass 711 complete native/model comparisons, 17 protected probes and 134 raw Linux calls; shared cursors stay unchanged; common-entry adoption is separately qualified |
| [Earlier open and close_range host and guests](docs/native-vfs-open-close-range-integration.md) | 14 objects, 28 ABI records, 14 relocations; 4336 directed comparisons, 282 persistent/Linux calls, 81 protected-memory checks and 33 returning controls; separate native 24-object gate |
| [Earlier open-description identity host](docs/native-linux-vfs-dupfd-query.md) | 12 objects, 23 ABI records, 11 relocations; 3993 directed comparisons, 275 persistent/Linux calls and 29 returning controls |
| [Dense seek and shared status flags](docs/native-linux-vfs-dense-flags.md) | 11 objects, 21 ABI records, 10 relocations; 3686 directed comparisons, 268 persistent calls, 268 actual Linux calls and 25 normally returning compiled controls |
| [Nine-object unified host](docs/native-linux-vfs-replacement.md) | 9 objects, 17 ABI records, 8 relocations; 2138 directed comparisons, 261 persistent calls, 261 actual Linux calls and 20 normally returning compiled controls |
| [Native dup2/dup3 adapter](docs/native-vfs-replace-syscalls.md) | Saved128/reply96/state8992; original graph validation, generation checks, shared references and final-reference release |
| [Historical unified guest r6](docs/native-vfs-unified-router.md) | Eight-object router plus packet/staging: 10 objects, 18 ABI records, 7 relocations; 8 PC/Q35 runs; each normal guest has 73 captures and 66 unified routes |
| [Unified replacement guest](docs/native-vfs-unified-replace.md) | Nine-object router plus packet/staging: 11 objects, 20 ABI records, 8 relocations; 10 PC/Q35 runs; each normal guest has 78 captures, 77 selected returns, 71 routes and 142 staging calls |
| [Dense-seek actual-exec guest](docs/native-vfs-dense-seek-guest.md) | Eleven-object router plus packet/staging: 13 objects, 24 ABI records, 10 relocations; 4 PC/Q35 runs; native DATA/HOLE results and precise returning wrong-provider detection |
| [Shared-status actual-exec guest](docs/native-vfs-status-flags-guest.md) | Same 13-object composition; 10 PC/Q35 runs; alias GETFL/SETFL, append and restored positional writes, full64 and private-page controls |
| [Open-description identity after actual exec](docs/native-vfs-dupfd-query-guest.md) | 14 objects, 26 ABI records, 11 relocations; 4 PC/Q35 runs, 28 positive post-exec queries, identical Linux ELF and two returning incorrect-provider detections |

The router admits bounded paths for numbers `0,1,2,3,8,17,18,19,20,32,33,72,77,257,292,436`.
These are sixteen routed numbers; their complete Linux syscall obligations
remain `IN_PROGRESS`. The profile retains eight descriptors, two inodes,
fcntl commands 0/1/2/3/4/1027/1030, dense-file seek origins 0/1/2/3/4, and one
already mapped 4096-byte user window. F_SETFL changes represented O_APPEND;
sparse extent maps and other mutable status flags remain outside this profile.
Range close supports flags 0 and 4 with cumulative generation preflight;
shared-table UNSHARE remains explicitly unsupported. The native anonymous
publisher and [file-exec publisher](docs/native-file-exec-paging-mode.md) also
check the actual CPU paging mode before publication or fault staging.
The private 96-byte reply tail stays in kernel storage. Actual user access
to that tail is refused in a separate guest diagnostic. General faultable
user copying, process ownership, remaining syscall semantics and whole-kernel
requirements remain open; full Linux acceptance is **HOLD**.

A separate [native write-admission export](docs/native-vfs-write-preflight.md)
checks the existing owner and byte-count rules without reading the supplied
user address or changing state. Its standalone host qualification retains
1474 complete comparisons, 26 memory guards and ten detected returning controls.

The [native read-admission export](docs/native-vfs-read-preflight.md) now checks
read permissions, EOF, the shared cursor and executable-pin invariants without
accessing the destination or publishing state. Qualification retains 1858
complete state comparisons, 960 actual Linux reads, 27 memory guards and 12
detected returning controls. This is admission only; recoverable user copying
and complete read syscall obligations remain open.

The separate [direct native write entry](docs/native-vfs-write-user.md) avoids
whole-page staging while retaining the existing owner's admission order and
full-width results. Its host qualification checks 2057 complete states, 160
persistent calls, 288 actual Linux writes, 56 memory guards and eleven compiled
incorrect controls. [Actual-exec PC/Q35 qualification](docs/native-vfs-write-user-guest.md)
retains six guest runs, including twelve correct write returns with the real
input page absent. Successful writes still require mapped source bytes;
recoverable required-byte faults and partial-copy publication remain open.

The [positional admission export](docs/native-vfs-pio-preflight.md) now checks
`pread64` and `pwrite64` before user access, preserving explicit-offset error
ordering and shared-cursor independence. It qualifies 3623 complete-state
cases, 648 actual Linux syscalls, 38 memory guards and sixteen returning
controls. This export leaves both the user address and all canonical state
untouched; copying and positional publication remain separate obligations.

The [native staged write commit](docs/native-vfs-write-commit.md) publishes an
admitted copied prefix and restores the original request. Its 128 actual
Linux memfd comparisons include partial writes and the pinned shmem behavior
that a first-byte fault can extend a sparse hole without moving the cursor.
The host campaign also passes 2898 independent state cases, 55 guards and
twelve compiled controls. The copied count is still supplied by an external
transport; this component does not provide hardware-fault recovery.

The [native read stage and commit](docs/native-vfs-read-stage.md) copy admitted
file bytes into resident staging, then advance the shared cursor only by the
reported user-copy prefix. Qualification retains 2055 stage and 6419 commit
state comparisons, 2304 actual Linux reads (including 64 positive partial
reads), 92 guards and fourteen returning controls. Native user-destination
store recovery remains a separate transport requirement.

The separately locked [native user-copy transport](docs/native-usercopy.md)
now executes the byte loop and supervisor page-fault recovery in one HIA
object. Its 74 PC/Q35 runs include 30 actual recovered faults with exact prefix,
full interrupted-register/flags checks, unchanged GS and four subsequent
resident-copy checks. It confines user access to an owned two-page window and
requires resident, physically disjoint kernel resources and a single-BSP
context. Its ordinary caller-clobber interface is separate from the handler's
full interrupted-frame preservation. Its [resident VFS composition](docs/native-usercopy-vfs.md)
now passes 52 PC/Q35 runs with 38 copy/commit calls and 22 recovered faults,
using actual prefixes for file publication. That composition retains an
assembly call coordinator. General process ownership, native syscall
coordination and the full Linux obligations remain open.

The subsequent [native HIA read/write coordinator](docs/native-vfs-usercopy-coordinator.md)
now performs admission, checked prefix borrowing, actual copying and file
publication within one native HIA call. Its separate privileged-view profile
preserves the exact raw-copy effect and ABI contract without changing ordinary
providers or their native gate. All 52 PC/Q35 coordinator runs pass with 22
recovered faults. This remains a bounded CPL0 call over exclusive resident
roots; general syscall entry and task-owned memory remain open.

The [positive CPL3 syscall composition](docs/native-vfs-usercopy-syscall.md)
connects that unchanged coordinator to the qualified native SYSCALL capture,
frame adapter and user return. Six cases on PC/Q35 pass 36 actual entries and
returns, 24 coordinator calls and 12 full-width `-ENOSYS` replies. Every call
compares all 21,448 root bytes and the complete captured and returned integer
frames. This separate qualification fixture retains a small assembly callback
router and does not replace the default boot path. Syscall-time fault recovery,
general process ownership and the complete Linux read/write obligations remain
open.

The subsequent [native HIA syscall-number dispatcher](docs/native-vfs-usercopy-dispatch-syscall.md)
moves read/write/unsupported selection into a separately qualified HIA
composition while preserving the original compiler and coordinator. Eight
mapped cases on PC/Q35 pass 16 guests and 48 observed dispatcher call/return
pairs, with complete root/frame equality and zero data-copy faults. Two mapped
high32 inputs establish this dispatcher's full-u64 selector contract; Linux
signed-low32 normalization remains a separate adapter. Assembly still marshals
frame/view arguments, and the default boot target is unchanged.

The [native HIA legacy virtio block driver](docs/native-virtio-blk-legacy.md)
now owns PCI discovery, legacy transport initialization and a complete resident
1,024-entry split queue. An unchanged kernel compiler builds its complete HIA
unit twice identically. Ordinary PC and Q35 runs complete 36 requests (24 reads
and 12 writes); all 12,288 read bytes and 131,072 final disk bytes agree with
independent initial-disk-derived expectations. Both initialization failures and
the queue-layout correction are retained. This is one exclusive BSP polling
queue over caller-owned resident resources. Crash durability, filesystems,
general DMA ownership and default-boot integration remain open.

The [versioned native FLUSH extension](docs/native-virtio-blk-flush.md) now
negotiates feature bit 9 and constructs real two-descriptor flush requests.
Four ordinary PC/Q35 writer/reader boots complete 54 requests: 30 reads,
12 writes and 12 flushes. Fresh guests reopen each writer's same unmodified
disk; all 15,360 read bytes and complete post-guest disk comparisons pass.
The explicit writeback backend retains flush handling. Clean restart visibility
and observed FLUSH completion do not establish crash or physical durability.

The initial [native HIA ext2 reader and disk composition](docs/native-ext2-virtio.md)
resolve absolute paths, return metadata and read direct/single-indirect
regular-file data, including sparse holes, from real ext2 images. The corrected
parser passes 476 native host calls. Six PC/Q35 guests across 1/2/4 KiB blocks
complete 49,152 sector reads entirely through HIA and 48 native filesystem calls;
all complete disk and resident-image bytes agree. Six further device controls
qualify nonzero subranges, the 8 MiB maximum snapshot and capacity refusals with
checked adjacent canaries. This is an eager read-only image under one exclusive
owner. VFS syscall attachment, writable filesystems, recovery and default boot
remain separate work; full Linux acceptance remains **HOLD**.

The subsequent [disk ELF execution composition](docs/native-ext2-exec.md)
loads `/bin/init` from independently created ext2 disks and reaches real CPL3
through native HIA ELF validation, page planning/filling, stack construction
and IRET. Four PC/Q35 executions compare disk-dependent CPU results and complete
user pages; two invalid-format cases refuse before user entry. Seven native
objects are bound into both boot formats. This bounded two-segment layout
retains assembly boot/page-table/observation glue and does not implement the
VFS `execve` syscall or general process ownership.

The initial [native ext2 VFS importer](docs/ext2-vfs-import.md) initializes the
existing canonical descriptor graph from two real disk files. The host
campaign passes 476 native calls, including 292 calls to unchanged VFS owners.
Six actual PC/Q35 guests add 82 import/open/read/seek/dup/close operations and
49,152 native sector reads, with complete state and output comparisons. These
are private resident copies, each bounded to 4,096 bytes; the guest operations
run directly at CPL0. That checkpoint leaves mount routing, per-read ext2
access, persistent writes, process syscall integration and default boot open. The
[full evidence](validation/native-ext2-vfs-20261211/README.md) preserves both
campaigns and the full Linux **HOLD** result.

The subsequent [complete regular-file pointer-tree extension](docs/ext2-indirect.md)
adds double- and triple-indirect reads in HIA. The final source passes 198 new
host calls and six new actual device boots with 396 parser calls. Coupled
regressions pass another 952 host calls and 18 device boots, including actual
disk ELF execution and the resident-VFS owner chain. Raw tree capacity is
recorded separately from Linux's smaller 4 KiB maximum-file-size policy.
The [source-bound capsule](validation/native-ext2-indirect-20261211/README.md)
retains all seven campaigns; directory, physical-image and resident-VFS limits
remain explicit. Full Linux acceptance remains **HOLD**.

The [disk-derived VFS syscall composition](docs/native-ext2-vfs-syscall.md)
now connects those resident imports to actual CPL3 `open/read/pread/lseek/dup/close`
through 32 native objects. Four PC/Q35 positives execute 88 real syscalls and
complete user returns; two missing-file cases refuse before user entry while
preserving the zero state. Full-width seek, shared cursors, FD reuse and exact
disk-derived bytes are checked. The [complete evidence](validation/native-ext2-vfs-syscall-20261211/README.md)
retains all six boots and independent frame/state/paging review. Each syscall
eagerly stages a mapped 4 KiB user page; faultable copy, mounted ext2, general
process ownership and default boot remain open.

The subsequent [HIA resident VFS bridge](docs/native-ext2-vfs-bridge.md) composes
packet construction, eager page staging, common VFS dispatch and reply copying
inside one native function. Its three resident roots use the existing disjoint
view profile. A fresh host campaign passes 110 calls; six fresh PC/Q35 boots
pass 88 actual syscall, bridge and CPL3 return pairs plus two pre-user refusals.
The ordinary 27-object graph binds 62 ABI records and 40 rel32 calls; six
standalone objects bring the complete boot graph to 33. Full context, user,
frames, paging and retained device ownership are checked. Internal four-stage
runtime counters are not claimed. [Raw evidence and independent review](validation/native-ext2-vfs-bridge-20261211/README.md)
retain the exact bounded contract; full Linux acceptance remains **HOLD**.

The [disk-program composition](docs/native-ext2-vfs-disk-exec.md) now loads real
ext2 `/bin/init` instructions before entering that same native VFS syscall
chain. HIA publishes the admitted entry metadata, plans/fills pages and builds
the initial stack; no user program is embedded in the boot image. Four PC/Q35
positives complete 88 syscall returns, and four file/ELF refusals preserve their
distinct publication boundaries. The ordinary graph reaches 32 objects within
the unchanged gate32, with 38 total native objects. Independent review checks
disk-derived code/data results and complete memory/native bindings. The
[retained evidence](validation/native-ext2-vfs-disk-exec-20261211/README.md)
also contains the 24-call metadata host campaign and earlier iterations.
This establishes bounded boot-time file execution, with execve, Linux exit,
default boot and general process ownership still outside this checkpoint.

## Build and verify

Requirements: Linux x86-64 host, the pinned native HIA compiler profiles, GNU binutils,
GNU make, Python 3 for host test orchestration, and QEMU system x86.

```sh
make foundation HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test-vfs-fd-fcntl HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test-multiboot-mmap test-multiboot-mmap-boot
make test-guest-io test-guest-pio
make test-net-e1000 HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
make test-net-ipv6 HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
make test-net-udp6 HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
make test-net-tcp6-native test-net-tcp6 HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
make test-net-tcp6-endpoint HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler
make test-x86-kernel-rf-pit HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler
make test-net-e1000-irq HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler
make test-net-tcp6-irq HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler
make test-net-tcp6-retransmit-native HEPTA_COMPILER=/absolute/path/to/hia-native-compiler
make test-net-tcp6-retransmit-device HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler
make test-net-irq-coalesced HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler LINUX_REFERENCE_NET_BUILD=/absolute/path/to/network-build
make test-x86-syscall-capture HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler HEPTA_SYSCALL_CAPTURE_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta
make test-vfs-scalar-syscalls test-guest-native-vfs-scalar-syscalls HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-lifecycle-syscalls test-guest-native-vfs-lifecycle-syscalls HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-exec HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-dupfd-syscalls test-guest-native-vfs-dupfd-syscalls test-guest-native-vfs-dupfd-exec HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-io-syscalls test-guest-native-vfs-io-syscalls HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-open-syscalls test-guest-native-vfs-open-syscalls test-guest-native-vfs-open-exec HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-exec-io-syscalls test-guest-native-vfs-exec-io-syscalls HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-truncate-syscalls test-guest-native-vfs-truncate-syscalls HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make test-vfs-exec-return-frame test-guest-native-raw-file-exec HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler
make bootstrap-hia-pf-user HEPTA_PF_USER_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_PF_USER_COMPILER_DIR=build/new-pf-user-compiler
make test-native-pf-user HEPTA_PF_USER_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta HEPTA_PF_USER_COMPILER_DIR=build/new-pf-user-compiler HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_USER_FRAME_COMPILER_DIR=/absolute/path/to/user-frame-compiler
make bootstrap-hia-link-scalar HEPTA_LINK_SCALAR_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta-core HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_LINK_SCALAR_COMPILER_DIR=build/new-link-scalar-compiler
make test-native-hia-scalar-link HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_LINK_SCALAR_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta-core HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_LINK_SCALAR_COMPILER_DIR=build/new-link-scalar-compiler
make bootstrap-hia-link-views HEPTA_LINK_VIEWS_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta-core HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_LINK_VIEWS_COMPILER_DIR=build/new-link-views-compiler
make test-native-hia-link-views HEPTA_COMPILER=/absolute/path/to/hia-native-compiler HEPTA_LINK_VIEWS_UPSTREAM_ROOT=/absolute/path/to/pinned-hepta-core HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_LINK_SCALAR_COMPILER_DIR=build/new-link-scalar-compiler HEPTA_LINK_VIEWS_COMPILER_DIR=build/new-link-views-compiler
make test-guest-file-reexec-native-return HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler HEPTA_USER_FRAME_COMPILER_DIR=/absolute/path/to/user-frame-compiler
make full-acceptance
```

The last command currently exits with status 2 (`HOLD`). It is a separate
whole-project requirement, not the success status of the component tests.
The source-bootstrap recipe and CI are in [docs/build.md](docs/build.md).

The new VFS gates are separate from the default `make test` dependency graph.
Their linked contracts give the required compiler paths and fresh output
directory options:

| Optional target | Contract |
| --- | --- |
| `test-native-virtio-blk-legacy` | [Native legacy virtio block I/O](docs/native-virtio-blk-legacy.md), [retained local evidence](validation/native-virtio-blk-legacy-20261210/README.md) |
| `test-native-virtio-blk-flush` | [Native FLUSH and clean restart](docs/native-virtio-blk-flush.md), [retained local evidence](validation/native-virtio-blk-flush-20261210/README.md) |
| `test-native-ext2-readonly` | [Native ext2 parser and exact buffer contract](docs/ext2-readonly.md) |
| `test-native-ext2-virtio` | [Actual native disk-to-filesystem reads](docs/native-ext2-virtio.md), [retained local evidence](validation/native-ext2-readonly-20261211/README.md) |
| `test-native-ext2-exec` | [Actual ext2 ELF loading and CPL3 entry](docs/native-ext2-exec.md), [retained local evidence](validation/native-ext2-exec-20261211/README.md) |
| `test-native-ext2-vfs-import` | [Native import and unchanged descriptor-owner host semantics](docs/ext2-vfs-import.md) |
| `test-native-ext2-vfs` | [Actual virtio-to-resident-VFS qualification](validation/native-ext2-vfs-20261211/README.md) |
| `test-native-ext2-indirect` | [Complete pointer trees against an independent host span reader](docs/ext2-indirect.md) |
| `test-native-ext2-indirect-virtio` | [Actual full-tree native device reads](validation/native-ext2-indirect-20261211/README.md) |
| `test-native-ext2-vfs-syscall` | [Actual disk-derived files through CPL3 syscalls](docs/native-ext2-vfs-syscall.md) |
| `test-native-ext2-vfs-bridge-host`, `test-native-ext2-vfs-bridge` | [HIA resident coordinator on host and through real CPL3](docs/native-ext2-vfs-bridge.md) |
| `test-native-elf64-load-metadata`, `test-native-ext2-vfs-disk-exec` | [Native ELF metadata](docs/native-elf64-load-metadata.md), [actual disk programs through the VFS syscall chain](docs/native-ext2-vfs-disk-exec.md) |
| `test-hia-object-snapshot` | [Immutable native link inputs](docs/native-vfs-linked-io.md#immutable-objects-between-admission-and-linking) |
| `test-linux-vfs-entry-snapshot`, `test-guest-native-linux-vfs-entry` | [Common Linux entry](docs/native-linux-vfs-entry.md) |
| `test-native-hia-link-subviews` | [Checked subviews](docs/native-hia-checked-subviews.md) |
| `test-linux-vfs-dispatch`, `test-vfs-close-range`, `test-vfs-legacy-open` | [Current common host](docs/native-linux-vfs-preadv-dispatch.md), [open/close scope](docs/native-vfs-open-close-range-integration.md) |
| `test-native-vfs-iovec`, `test-linux-vfs-iovec-dispatch` | [Native vector adapter](docs/native-vfs-iovec-composition.md), [vector compatibility](docs/native-linux-vfs-preadv-dispatch.md) |
| `test-native-vfs-preadv` | [Native positional vector adapter](docs/native-vfs-preadv-composition.md), [actual main Make evidence](validation/native-vfs-preadv-main-20261209/README.md) |
| `test-linux-vfs-preadv-dispatch`, `test-guest-native-vfs-preadv` | [Current positional common entry](docs/native-linux-vfs-preadv-dispatch.md), [actual main guest evidence](validation/native-vfs-preadv-main-guest-20261209/README.md) |
| `test-guest-native-vfs-iovec` | [Vector I/O after actual exec](docs/native-vfs-iovec-guest.md) |
| `test-native-vfs-preadv2`, `test-linux-vfs-preadv2-dispatch`, `test-guest-native-vfs-preadv2` | [Positional-v2 guest contract](docs/native-vfs-preadv2-guest.md), [current common composition evidence](docs/native-vfs-common-integration.md) |
| `test-native-hia-view-prelink24` | [Separate 24-object native admission](docs/native-hia-view-prelink24.md) |
| `test-native-hia-view-prelink32` | [Explicit 24/32-object consumers and compiled guest controls](docs/native-vfs-common-integration.md) |
| `test-guest-native-vfs-close-range`, `test-guest-native-vfs-legacy-open` | [Open and range close after actual exec](docs/native-vfs-open-close-range-integration.md) |
| `test-guest-file-exec-paging-mode` | [Live-mode refusal and successful retry](docs/native-file-exec-paging-mode.md) |
| `test-vfs-replace-syscalls` | [Replacement adapter](docs/native-vfs-replace-syscalls.md) |
| `test-guest-native-vfs-unified-router`, `test-guest-native-vfs-unified-replace` | [Original guest](docs/native-vfs-unified-router.md), [replacement guest](docs/native-vfs-unified-replace.md) |
| `test-vfs-fionread-syscalls` | [Native regular-file FIONREAD](docs/native-vfs-fionread-syscalls.md) |
| `test-hia-vfs-fionread-dispatch`, `test-guest-native-vfs-fionread` | [Common route and actual CPL3 FIONREAD](docs/native-vfs-fionread-integration.md) |

The bounded regular-file `ioctl(FIONREAD)` provider now executes native HIA
against the canonical FD/OFD/inode graph. It publishes exactly the four-byte
Linux result, including negative and truncated differences after seeking past
EOF, while preserving all file state. Its independent host qualification
passes 2,799 graph/boundary comparisons, 1,332 real Linux ioctl comparisons,
72 protected-memory calls and ten compiled incorrect implementations. The
[common route and actual CPL3 integration](docs/native-vfs-fionread-integration.md)
also pass 11,196 complete-root calls, 4,336 prior route checks and two compiled
adapter controls. The identical ELF passes Linux and both PC/Q35 guests;
the guests detect the compiled wrong-subtraction provider at their exact
user-space byte comparison. Each positive guest executes 20 scenario ioctl
calls, including 18 FIONREAD commands and two invalid-fd precedence checks.
General faultable user copying and the full Linux ioctl obligation remain open.

The completed [common VFS integration](docs/native-vfs-common-integration.md)
qualifies the positional-v2 guest and retained scalar/vector paths on a frozen
source snapshot: 68 PC/Q35 runs across eleven suites, 29,028 native model
comparisons, 2,622 actual Linux comparisons, 52 protected-memory calls and 17
compiled implementation controls. Native admission selects the separately
locked 24- or 32-object profile and binds the same complete input and output
at the final guest link. The source closure includes the external RWF patch;
workers resolve the emulator before changing directories. The original gates,
bounded exclusions and full-target obligations remain intact.

After FIONREAD adds the twenty-first bounded syscall route, a separate frozen
regression repeats all eleven prior guest suites and the full 31,650-call host
campaign successfully. The common bundle contains 23 objects, and the common
guest transport contains 25; exact admission counts and the existing controls remain
checked. [Integration evidence](docs/native-vfs-fionread-integration.md) records
the new source identities separately from the earlier composition checkpoint.

## Evidence and boundaries

The default regression at public checkpoint `5139a71` completed with exit 0:
170 test commands invoking 109 distinct Python test scripts. Its
[complete local evidence](validation/default-test-public-20261208/) is separate
from the earlier [62bce5 checkpoint](validation/default-test-20261208/).
This qualifies that checkpoint's default dependency graph. Optional component
gates, remote CI conclusions and the independent `full-acceptance` command
retain their own evidence requirements.

The initial native campaign passed 9,895 allocator ABI calls, including 32 fixed
random traces, plus a separate guard-page campaign. Later commits add native
E820 and multi-arena routing checks; inspect each exact-commit CI receipt for
current counts, QEMU negative controls and object identities. Two QEMU configurations
passed the boot fixture; an always-success stub and an out-of-bounds HIA program
both entered the explicit guest failure path. Source/object/image hashes and
the exact observed commands are retained in [validation/](validation/).

Most user/file/device fixtures use one CPU and exclusive ownership; the
separate two-CPU campaigns cover only their declared ownership protocols.
General process lifecycle, Linux ABI coverage, SMP integration, persistent
filesystems, socket networking and the driver/platform matrix remain open.
The source ledger records both native HIA and remaining non-HIA target files
under `src`/`arch`; exact checkpoint counts are retained with each campaign.
All 17 whole-system gates, 422 syscall-table obligations and 659
source-family obligations remain pending. Component success does not close
those broader obligations. The exact source and CI receipts are linked from
[docs/implementation-status.md](docs/implementation-status.md).

- [Initial audit and full target](docs/initial-audit.md)
- [Allocator ABI and invariants](docs/allocator.md)
- [HIA E820-region admission contract](docs/e820-region.md)
- [Native HIA multi-arena router contract](docs/arena-router.md)
- [Build and test instructions](docs/build.md)
- [Pinned Linux shmem file and exec reference](docs/pinned-linux-shmem-reference.md)
- [Full compatibility ledger](compatibility/coverage.json)
- [Ordered implementation backlog](docs/next-steps.md)
- [Native descriptor flags and duplication](docs/vfs-fd-fcntl.md)
- [Native raw memory-map parsing](docs/multiboot-mmap.md)
- [Multi-arena allocator initialization](docs/pmm-multi-init.md)
- [Guest variable-length I/O](docs/vfs-guest-io.md)
- [Guest positional I/O](docs/vfs-guest-pio.md)
- [Native e1000 DMA and external packet evidence](docs/net-e1000-native.md)
- [Native owned Ethernet/ICMPv6 device composition](docs/net-ipv6-native.md)
- [Native IPv6 UDP device composition](docs/net-udp6-native.md)
- [Actual native PIC/PIT IRQ capture and return](docs/native-kernel-rf-pit.md)
- [Actual native e1000 INTx completion](docs/native-e1000-irq.md)
- [Native phase-masked INTx, real bursts and Linux TCP counterpart](docs/native-e1000-coalesced-irq.md)
- [Native TCP6 deadline and retransmission ownership](docs/net-tcp6-retransmit-native.md)
- [Automatic TCP6 retransmission through actual PIT time and DMA](docs/net-tcp6-retransmit-device.md)
- [Actual Linux sockets recovering through native HIA retransmission](docs/native-tcp6-linux-retransmit.md)
- [Repeated file exec with full native return](docs/native-file-reexec-user-return.md)
- [Native raw SYSCALL entry in canonical VFS guests](docs/native-vfs-syscall-capture.md)
- [Native lseek and F_GETFD coordination from captured registers](docs/native-vfs-scalar-syscalls.md)
- [Native dup and close planning and publication](docs/native-vfs-lifecycle-syscalls.md)
- [Native F_SETFD and actual CLOEXEC effects](docs/native-vfs-fcntl-syscalls.md)
- [Canonical native F_DUPFD and minimum-descriptor publication](docs/native-vfs-dupfd-syscalls.md)
- [Native raw capture through file exec and repeated exec](docs/native-raw-file-exec.md)
- [Native CPL3 page-fault capture and bounded demand-zero recovery](docs/native-pf-user.md)
- [Native canonical read/write coordination and byte publication](docs/native-vfs-io-syscalls.md)
- [Native openat allocation, truncation and executable-pin coordination](docs/native-vfs-open-syscalls.md)
- [Native HIA typed scalar object linking and prelink admission](docs/native-hia-scalar-link.md)
- [Native HIA borrowed-view object linking and guarded prelink admission](docs/native-hia-borrowed-link.md)
- [Execution-pin I/O: completed host evidence and unfinished guest boundary](docs/native-vfs-exec-io-host.md)
- [Execution-pin I/O after actual file exec and strict canary qualification](docs/native-vfs-exec-io-syscalls.md)
- [Native ftruncate with complete canonical graph and executable-pin admission](docs/native-vfs-truncate-syscalls.md)

Kernel implementation authored here uses GPL-2.0-only. Reference files under
`third_party/linux/` retain their upstream notices; see [NOTICE](NOTICE).
