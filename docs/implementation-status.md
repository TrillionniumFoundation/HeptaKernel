# Integrated implementation status

The target remains the complete Linux 7.3.4 source, behavior, ABI, architecture
and platform scope pinned in `compatibility/coverage.json`. All 17 whole-system
gates, 422 x86 syscall-table rows and 659 source-family obligations remain
in scope and pending. Full Linux acceptance is **HOLD**; no complete gate or
syscall obligation has been marked verified.

## Ordinary owned pathname capture — 2027-01-02

The [owned pathname capture composition](native-ext2-owned-path-capture-v1.md)
passes **279 actual calls**: 48 standalone captures and all 231 previous
parent-aware descriptor lifecycle calls. Each combined open captures the
actual readable source and reaches the original complete resolver/publication
helpers through a single HIA entry. All 53 original function bodies remain
byte-identical.

The twelve-object graph contains 29 exports, 46 ABI records and 17 rel32 imports.
All 29 exports pass the unchanged 65,536-byte strong-stack policy; the maximum
requirement remains 65,104 bytes. Fresh construction uses 25 HIA compiler
processes and one ordinary gate. Complete saved replay and 20 semantic
corruption refusals pass, with the complete 404-source union unchanged.

The workspace is 1,340,288 bytes and requires 328 pages. The previous 327-page
lease does not cover this extent. Production address-space acquisition,
workspace lifetime and caller routing remain the next integration obligations.
The [actual R4 records](../validation/native-ext2-owned-path-capture-r4-20270102/README.md)
retain the exact scope; no full-system gate or syscall completion is inferred.

## Ordinary parent-aware string paths and descriptor lifetimes — 2027-01-02

The [string-openat lifecycle composition](native-ext2-typed-openat-string-v1-lifecycle.md)
passes 231 actual ordinary calls across three block-size fixtures, retaining
four live allocations throughout each flow: 105 original prefix calls and
126 added parent/alias/lifetime calls.
The complete nine-object graph has 18 exports, 27 ABI records and nine rel32
bindings. All 18 exports pass the unchanged 65,536-byte strong-stack policy;
the maximum requirement is 65,104 bytes. Fresh graph construction records
19 HIA compiler processes and one native admission gate.

Saved checking replays all 231 complete original observations with no new
HIA compiler, gate, subject call or subject-library load. All 38 lifecycle and
actual-receipt controls and 13 exact Core restoration controls pass. The original
394-file source union is preserved. The new independent CI binds 402 exact inputs
before and after execution and retains full archive or raw failure evidence.
Original failed model, missing-bootstrap-receipt and Python 3.14 process-audit
attempts remain preserved with the successful Python 3.12 execution.

[Original and independent receipts](../validation/native-ext2-string-lifecycle-r1-20270102/)
bind the complete 2,366-member archive. This qualifies ordinary caller-owned
buffers and the continuous pathname/FD/OFD composition. Production user-pointer
capture, device-backed caller routing, real workspace lease integration and
default adoption remain separate work.

## Current default and acceptance inventory — 2027-01-02

The current native integration checkpoints are:

| Integration | Actual execution and independent verification | Remaining production boundary |
| --- | --- | --- |
| [Exec joint frame owner and PMM](exec-joint-frames-native-v1.md) | 373 actual host-native calls: 28 successes and 345 refusals; complete 73,634-byte loaded text, 56 actual predecessor-linked calls and nine semantic saved controls. | Real physical-frame provider and materializer composition, publication and old-address-space retirement. |
| [Owned-input exec transaction and terminal tables](exec-owned-transaction-native-v1.md) | 55 actual native calls across 21 scenarios: 29 zero returns and 26 refusals, with all 645,840 root bytes compared after every call. All 65 pure checks, 12 semantic saved controls and three original strong stack analyses pass; maximum required stack is 65,200/65,536 bytes. The complete 1,164-member archive passes independent byte/mode readback. Independent hosted run 53305412919 also passes all stages and its 5,596-member archive. | Compose production user-pointer capture, real physical materialization, terminal publication and retirement of the old address space. |
| [First-exec eight-page materialization](exec-materialize-guest-v1.md) | 110 PC/Q35 guests, 110 attempts, 108 returns, ten complete copies, 92 refusals and eight exact compiled-defect rejections; 27 saved-memory regressions and complete zero-new-guest replay. | Real provider/caller composition, terminal publication and old-address-space retirement. |
| [Directory FD operations under real 327-page leases](directory-workspace327-fd-guest-v1.md) | Two PC/Q35 guests, 138 public HIA calls, 14 directory calls and 32 retained hardware-fault checks; complete traces and nine saved-data controls replay successfully. | The CPL3 composition below now joins these live owners; complete regression migration and production routing remain. |
| [Complete CPL3 directory matrix with owner-v2 leases](directory-workspace327-fd-cpl3-guest-v2.md) | All ten original cases on PC and Q35: 20 guests, 1,728 complete public HIA returns, 62 user returns and 1,008 full-state trace events; full saved replay and 2,108-member archive readback pass. Independent hosted run 53293169994 now also passes every stage, including the complete 7,651-member evidence archive. | The separately qualified v3 device producer is recorded below; pathname resolution and production routing remain. The v2 image supplies an exact immutable ELF snapshot. |
| [Device-produced snapshot and complete CPL3 directory matrix](directory-workspace327-fd-cpl3-guest-v3.md) | All ten cases on PC/Q35 pass: 20 guests, 106,532 actual sector reads, 1,928 complete public HIA returns, 62 user returns and 1,008 full-state traces. All four strong stack phases pass for every case; saved replay and all 25 device, 45 transport, 30 trace and 140 projection controls pass. The full 4,079-member archive passes byte/mode readback. | Pathname resolution and production syscall routing; exclusive DMA/context lifetime remains retained until guest exit. The snapshot is logically immutable in this fixed guest, with supervisor-writeable NX=0 mappings. |
| [Fresh runtime120 heap and scalar usercopy](prepared-runtime120-heap-fresh-v1.md) | The newly source-built and independently admitted image now passes all 34 original PC/Q35 guests, 172 returns and 196,608 complete heap-frame bytes. Independent saved replay rejects all 16 controls; complete fresh/saved archive readback passes. | Remaining vector and descriptor consumers and production-entry integration. Hosted run 53295862721 also passes the full fresh build, 34 guests, saved controls and 15,452-member archive. |
| [Fresh runtime120 complete prepared shared VM](prepared-runtime120-shared-vm-fresh-v1.md) | All 35 original cases pass: 27 positive guests, eight early refusals and 372 returns. Independent saved replay checks all 19 controls; thirty actual-capture data tests and complete 6,556/454-member fresh/saved archives pass. Hosted run 53299909335 also passes the full independent build, all 35 guests, saved controls and 14,634-member archive. | The separately completed 24-case default matrix is recorded below; bind all three campaigns into the new production entry. |
| [Fresh runtime120 complete original default workload](prepared-runtime120-default-fresh-v1.md) | Local R4 passes all 24 actual guests, 696 returns, 61 independent tests and 36 saved controls: 35 refusals and one permitted hardware A/D change. The complete 734-file source closure remains unchanged; all 8,567 archive members pass full byte/size/mode readback. Independent hosted run 53308778571 also passes all 24 guests, 696 returns, 36 controls and the complete 13,556-member archive. | The v4 entry now binds this report with heap34/shared35 and passes actual adoption/readback; extend it with the qualified umask19 and qualify the selection path. |
| [Fresh runtime120 complete umask workload](prepared-runtime120-umask-fresh-v1.md) | All 19 original workloads pass: 184 complete returns, 104 umask calls, 12 independent pure checks and 22 rejected saved changes. All 744 source identities remain unchanged; the complete 7,107-member archive passes byte/size/mode readback. | Bind this exact fresh120 report with the default24, heap34 and shared35 reports in the production entry, and independently execute its hosted reproduction. |
| [Fresh runtime120 production entry v4](production-kernel-v4.md) | Actual adoption and independent readback both pass all original isolated saved checkers: 93 cases, 1,240 retained returns and 71 controls per execution. The complete 743-file entry closure and all 23,326 archive members remain unchanged. Neither entry run launches new HIA, gates, subjects or guests. | Extend the exact same-image binding with the completed umask19 report, qualify the complete fresh entry and explicitly verify default selection. |

The [fresh runtime120 builder and independent admission](prepared-runtime120-fresh-build-v1.md)
now pass 244 + 124 actual HIA compiler invocations, eight ordinary native
gates, complete loaded-byte/relocation bindings and the four original
strong stack analyses. The builder binds 542 source files and 4099 profile
inputs; the 48 source-plan and 59 saved-reader tests pass. A subsequent
data-only readback adds no HIA/native/guest execution. Hosted run
[53288965153](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53288965153)
also passes the complete fresh-build/admission/readback chain and its
7,291-member archive. The 1,852-member local build archive retains its separate
identity. The fresh heap/scalar campaign above supplies new guest evidence
for those exact locally built images; other guest consumers retain their own
qualification requirements.

The [runtime109 retained-source binding correction](runtime109-retained-native-binding-v1.md)
keeps the original recursive native reader in its recorded source root and
passes eleven cross-root regression/refusal cases. This fixes the concrete native-reader
source-root mismatch. Hosted run 53261834093 builds and rereads the 109-object
image successfully, then exposes a separate wrong-root call in the guest's
preflight provider. Original runtime105's 24 guests and saved verification pass.
The provider correction now passes 27 original-root regressions. The
[retained runtime109 resume](runtime109-retained-guest-resume-v1.md) passes
32 restoration/accounting checks and preserves all four original roots,
971 build inputs and pinned verification tools. The failed hosted run
53285799301 exposed two missing stack-proof documents before the guest loop.
Their exact original runtime105 payloads now restore the full 215-file proof
closure. Corrected hosted run
[53293406825](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53293406825)
passes restoration and its final unchanged-input readback, then fails before
the first guest in the original report traversal: `campaign_safe_output` treats
a nested `source_inputs` record as a path-to-receipt inventory and raises a
`TypeError`. Its complete 98-member failure archive remains retained. The
[hosted failure receipt](../validation/runtime109-retained-resume-hosted-20270102/failed-53293406825.json)
keeps this open blocker separate from the repaired proof-source restoration.
The complete 45-boot campaign and saved replay remain unqualified. The independent fresh chain retains its
[corrected execution budget](runtime109-fresh-ci-execution-budget-v1.md).
Full guest acceptance remains open until the original complete gates pass.

The default `make` entry is `production-kernel-v3`, selecting the qualified
105-object image. The [runtime105 adoption record](runtime105-restored-default-adoption-v1.md)
binds its original 24-case guest campaign, 696 syscall entries and 696 returns.
The separately qualified [runtime108 no-child accounting route](disk-init-getrusage-nochild-runtime-v1.md)
and [runtime109 initial-task identity route](runtime-initial-task-identity-v1.md)
retain their original composed images and guest campaigns. The runtime109
umask graph is a different candidate with a separate build and 45-boot
qualification requirement. Matching object counts do not identify the same
runtime graph.

The current [acceptance manifest](../compatibility/coverage.json), snapshot
`atomic-llist-component-progress-20261231`, contains:

| Obligation | In progress | Not implemented | Complete |
| --- | ---: | ---: | ---: |
| Whole-system gates | 14 | 3 | 0 |
| x86-64 syscall-table rows | 46 | 376 | 0 |
| Source families | 9 | 650 | 0 |

Both inventory completeness and full rewrite completion remain false. The
dated sections below preserve their historical inventories and image choices.

The [shared configuration v2 native campaign](native-disk-init-shared-config-v2-qualification.md)
now closes its ordinary two-object compilation and call gate: 24 actual HIA
compiles, 246 correct calls and five detected incorrect-graph calls. Every one
of the 251 attempts has a known return and complete observation. Independent
saved replay checks the original journals, complete roots and stack proofs.
The [cold brk metadata producer](native-disk-init-brk-boot-prepare-v1.md)
now composes the original policy with ELF memory ranges and the heap ceiling:
28 actual HIA compiles and 821 attempted/returned/fully observed native calls
pass, with the original and repaired qualification revisions both retained.
Cold accepted-image custody, privileged VM activation and the final runtime
remain separate composition requirements.

The isolated [prepared anonymous-init caller profile](native-hia-panoncall.md)
has also reproduced its exact released lock. Its full 45-byte privileged
name is checked as two bounded chunks; candidate and released runs each pass
141 source refusals, 16 capacity-boundary compilations, 33 structural controls
and six byte-identical old-profile objects. Its 16 arithmetic transport calls
per run are distinct from real initializer or guest execution. Existing
profiles, instruction limits and the ordinary prelink gate remain unchanged.

The [CAS32 provider](hia-kernel-cas32-v1.md) and
[23-interface atomic32 core](linux-atomic32-core-v1.md) already have complete
native component records. Their [six derived and six conditional interfaces](native-linux-atomic32-extensions-v1.md)
now also have complete native original-C qualification. The retained r2
campaign records 24,239 HIA returns, including five incorrect-control returns,
24,234 original-C returns and 36 separate expected misalignment terminations.
Its 23 saved-record controls pass. All 20 pre-existing source inputs match
the current main source; the four delivered source files match the executed
r2 closure. The original r1 and r2 records, 24,003 archived files and complete
byte/mode checks remain intact. Current-source rebinding and saved replay add
zero new target calls. Production data-structure adoption remains open; the
older first-build and source-only notes retain their historical scope.

### Completed accounting components and original QEMU routes

The new [clock-to-CPU transaction](native-task-cpu-clock-step-v1.md) passes
452 native calls through four complete objects, including four separately
compiled full-u64 refusal controls. Its complete export stack requirement is
32,416 bytes within the unchanged 65,536-byte component policy. The explicit
[portable Make and CI entry](task-cpu-clock-step-entry-v1.md) restores eight
original compiler files and has completed a separate 452-call current-input
campaign, original saved replay and fifteen saved-record controls. Its final
eleven entry tests pass. The current entry binds 96 inputs: 85 historical
snapshot files and eleven dependencies found by observing actual provider
reads. The original records remain unchanged; the correction and both entry
source revisions are retained separately. These are numerical component and
reproducibility results; physical HPET, current identity and phase hooks
remain the next production boundary.

The [hosted clock-step run53189455466](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53189455466)
subsequently completed every step successfully at `ee6301d7`. Its independent
452-call execution and fifteen saved-data controls are retained in the
[original artifact and readback](../validation/task-cpu-clock-step-hosted-53189455466/).
Local artifact readback checks all 280 ZIP members, 85 source payloads and
96 restoration source identities without adding target execution.

The [coupled clock/CPU/accounting transaction](native-task-cpu-clock-account-v1.md)
now qualifies seven complete objects and twelve exports. It stages both
public owners and commits them only after complete-u64 success from the
clock step and original accounting publisher. The corrected campaign passes
653 actual calls: 646 bridge calls and seven original initializer/publication
support calls. Its retained history initializes real subviews in one backing
allocation; four post-store high-word refusal controls preserve both public
owners. All twelve export stack graphs fit, with a maximum requirement of
39,328/65,536 bytes. Native and independent replay bind 109 source files;
twenty-six saved-record controls and ten actual source-read controls reject.
The initial 100-file campaign remains separate historical evidence. This
transaction still needs the real protected HPET sample, current-task owner
and phase-boundary transport before it supplies production CPU time.
The separate [portable accounting entry](task-cpu-clock-account-entry-v1.md)
has also completed all 653 native calls and twenty-six saved-data checks after
restoring its compilers to new paths. Its hosted result remains separately
observable through the dedicated workflow.

The ordinary source-only stage for the following accounting components is
closed. Use these final native and saved records when selecting new work;
older source-only notes below retain their historical scope.

| Completed component gate | Final observed result |
| --- | --- |
| [times values v1](native-task-times-values-v1.md) | 497 calls: 491 correct calls, including 34 protected-page calls, and six incorrect-graph calls; saved replay passes. |
| [Accounting/reap v1](native-task-accounting-reap-v1.md) | 292 actual calls through the complete six-object graph; saved replay passes. |
| [Wait4 options/accounting v2](native-task-accounting-reap-options-v2.md) | 4,160 actual calls, all 64 legal option subsets, retained consume-once histories and nine rejected saved-evidence controls. |
| [Isolated QEMU, original file-exec routes](qualified-qemu-module-isolation-v1.md#complete-original-workflow-routes-on-desktop) | 1,685 native exec-image checks and 56 actual PC/Q35 QEMU runs; the separate Linux oracles pass 23 execve-prefix and 89 O_TRUNC raw calls. |

[GitHub Actions run 53128018819](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53128018819)
independently passes both v1 accounting campaigns and their zero-call saved
replays at `41365ce734e54723e4518e0286ec06efaa8aad6f`. Its
[original artifact ZIP](../validation/native-task-accounting-values-ci-v1-20270101/hosted-41365ce7-original.zip)
and [complete readback](../validation/native-task-accounting-values-ci-v1-20270101/hosted-41365ce7-readback.json)
are retained with the successful job results. The v2 final batch and earlier
qualification attempts keep separate counts in their own evidence.

The Python 3.13 [hosted v2 run 53131648711](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53131648711)
at `a5c80a32971d82c60e8b7697a1fe23df39c660bc` also passes every step:
4,949 native calls across the three campaigns, three zero-call replays,
nine evidence controls and ten fresh-process launch controls. Its
[original artifact and independent readback](../validation/native-task-accounting-values-ci-v2-20270101/README.md)
retain the earlier Python 3.13 failure separately. The static decoder now
passes the same binary and argument checks through both process-launch APIs.

These close component and emulator regression stages. Real current-task
ownership, accounting producers and faultable usercopy remain production
integration dependencies. The default stays at runtime105; complete counts
remain zero for all 17 system gates, 422 syscall rows and 659 source families.

## Historical native integration and scope — 2026-12-25

The coverage manifest at this checkpoint had 13 `IN_PROGRESS` and four `NOT_IMPLEMENTED`
whole-system gates, 42 `IN_PROGRESS` and 380 `NOT_IMPLEMENTED` syscall rows,
and five `IN_PROGRESS` and 654 `NOT_IMPLEMENTED` source-family rows.
`inventory_complete` and `full_rewrite_complete` remain false. Older dated
sections below preserve their own inventories and candidate evidence.

The shared ordinary runner now includes both bitmap rank and replacement;
the public build/host/saved path passes 42,528 and 26,624 actual native calls.
The original 27 routes and machine observers are unchanged. All 280 historical
static controls and the new shared29 controls pass. See
[shared bitmap integration](native-linux-bitmap-shared-integration.md).

Fourteen new [byte/string](native-linux-string-v1.md) and
[intrusive-list](native-linux-list-v1.md) exports pass complete host-native
campaigns, protected-memory checks and independent saved verification. Their
default-image adoption remains a separate integration task. These component
results do not close the concurrency, upstream test compatibility, whole-system
workload or complete HIA closure gates.

The [fresh runtime101 regression](runtime101-regression-20261225.md), bound to
source `832fb7d4`, completes a new 101-object build and 34 original guest boots:
12 writable, 12 readonly, six process-exit and four timer cases. It records
1,074 actual syscalls and 1,068 returns; separate saved readback passes all
34 cases without new boots. Its evidence remains separate from the
103-object device/string candidate and the complete current 83-target matrix.
The current workflow adds `test-disk-init-large-directories` to the historical
82-target inventory. Thirty-four boots cover four guest campaigns; boot counts
and named Make targets are tracked separately.
The [current target inventory](../validation/runtime-target-inventory-20261225/source-inventory.json)
checks the workflow's actual Make invocation against its recorded target list:
nine source/model, 18 component, 15 image/control, 13 host, 27 guest and one
cache target. This source inventory grants no unexecuted target credit.

The [device/string runtime103 candidate](native-disk-init-device-prepare-string-v1-qualification.md)
now also completes its own 34 actual boots, 1,074 syscall entries and 1,068
returns on one 2,530,632-byte image. All four positive stack proofs and six
real ELF rejection controls pass. Its independent original saved readback
passes all 34 cases. Strict postqualification, stack mutation cohorts, managed
cache and complete target coverage retain separate qualification records.
The default runtime selection at this checkpoint remained 101 objects.

## Qualified local QEMU runtime restored — 2026-12-23

The [locked QEMU runtime](../validation/qualified-qemu-recovery-20261223/README.md)
has been restored from the existing committed ext2 guest capsule. Complete
archive verification covers 1,503 payload files; only 171 runtime files are
extracted. The original executable, wrapper, loader, firmware and library pins
pass, and one actual version query exits zero. All 50 loader-resolved files
stay inside the captured runtime. No global packages or pins are changed.

The local QEMU artifact-access blocker is closed. This environment result adds
zero guest executions, machine initializations or HIA compilations. Actual
guest qualification and all 17 whole-system gates remain separate obligations.

## Native HIA jiffies64 comparisons — 2026-12-23

The five existing [jiffies64 HIA exports](native-linux-jiffies64-native.md) now
pass 7,488 actual ordinary native calls. All complete 64-bit result words are
canonical zero or one. The original corpus retains 7,488 named cases and 7,456
distinct export/argument tuples, including exact-half-period behavior and long
ranges. Two identical 3,752-byte objects pass original Core admission; the
maximum standalone stack requirement is 6,736/65,536 bytes. All 84 frozen build
inputs match the integrated main source bytes and modes.

The common observer now checks the exact bool result code and source signature
while continuing to read the complete return register. Ten dedicated controls,
55 existing shared controls, 12 original models, six adapter controls and ten
source checks pass. Eleven semantic source counterexamples are retained.
Independent exact-original-C validation matches all 7,488 cases with UBSan;
its recovered evidence is separate from native execution. Saved native replay
rechecks all 7,488 calls with zero new execution. The time workflow now has six
components. Live jiffies acquisition, HZ conversion, timer delivery, concurrent
timekeeping and complete-kernel integration remain open.

## Native protected-page time-predicate refusal — 2026-12-23

The [protected-page campaign](native-linux-time64-predicates-protected-native.md)
passes nine actual HIA calls: six equality and three epoch checks. All argument
pages, including the nominally valid equality operand, have `PROT_NONE` before
entry. Every malformed length returns encoded `EINVAL`; fifteen complete pages
remain unchanged, with 122,880 before/after bytes retained. A separate actual
protected-byte read exits through SIGSEGV and makes zero HIA calls.

Ten pure-data controls and logged Make saved replay pass. Replay rechecks the
nine calls and fault control with no new execution. The durable 335-member
capsule retains 82 project inputs, 68 tool inputs and 103 build files. The PASS
comes from a complete recovery campaign after a host restart erased the earlier
temporary files. Kernel usercopy, general fault recovery, concurrent unmapping,
guest execution and default-runtime integration remain open.

## Native HIA calendar conversion and time predicates — 2026-12-23

The [calendar and predicate increment](../validation/linux-calendar64-and-predicates-native-20261223/README.md)
adds three real HIA exports. The calendar conversion preserves the pinned Linux
unsigned32 promotion/wrap behavior before returning signed64 seconds as data.
It passes 429 actual six-scalar calls. The equality and epoch predicates accept
all raw fields, reject incorrect view lengths before loads, and pass 4,392
actual calls over 2,196 distinct vectors at two alignments. All 632,756 predicate
root/guard bytes match. Scalar-only qualification now executes each case once.

Each component has two identical compiled objects, original Core admission,
complete loader binding, 80 frozen inputs and execution-free saved replay.
Standalone stack maxima are 13,456 and 10,480 bytes under the unchanged 65,536
limit. Independent exact-original-C runs match 429 calendar and 2,052 predicate
cases; these are separate from HIA calls. Twenty-five model tests, twenty-one
source tests, 49 semantic witnesses, eight calendar-observer controls and the
55 final shared controls pass. Complete originals and independent calendar
review are retained. Whole-Linux gates, clock syscalls and default-runtime
adoption remain open.

## Native time values and checked arithmetic — 2026-12-23

The [time64 native campaign](../validation/linux-time64-native-20261223/README.md)
qualifies five existing value exports and three new checked arithmetic exports
with 9,266 actual host calls over complete independent corpora at two alignments.
Every original root and both guards are compared. Separate saved replay checks
the original observations with zero new compiler, decoder, library load or
subject call. Seventeen observer controls and 25 replay controls reject altered
arguments, roots, counts, compiler identities and admission records.
Twelve shared ordinary-ELF controls also pass; fresh R4 native campaigns bind
loader-visible metadata before loading and preserve the same 9,266-call result.

The new arithmetic source implements normalization, signed timespec addition
and subtraction, with explicit intermediate/normalization overflow refusal.
It passes 11 independent model tests and ten actual-HIA source tests, including
13 semantic mutation witnesses. These helpers have not been routed through
clock hardware, kernel timekeeping or clock syscall entry/copyout. The full
scope and [remaining acceptance boundaries](full-hia-rewrite-blockers-20261223.md)
remain open.

## Native time64 readonly shared-root behavior — 2026-12-23

The [readonly-alias runner](native-linux-time64-readonly-alias-native.md) now
executes all 1,728 published physical-root vectors against the actual HIA compare,
safe-add, checked-add and checked-subtract exports. Both readonly arguments share
one allocation; output stays separately owned. All 898,560 before/after root
bytes, mappings and ABI words match the independent models. Twenty-four pure
observer controls and independent execution-free saved replay pass.

The final 92-input campaign retains all compiler/gate/link/load/subject events
and earlier failed loader-lifetime history. The runner holds both sealed library
contexts alive so recycled descriptor paths cannot select an earlier handle.
Logged Make controls and replay also pass through a path containing spaces;
the existing time64 workflow has a separate alias job. The complete 1,234-file
[evidence capsule](../validation/linux-time64-readonly-alias-native-20261223/README.md)
preserves every original observation. HIA function bodies and ABI contracts are
unchanged; syscall, fault, SMP and default-runtime integration remain open.

## Native HIA old-timeval conversion — 2026-12-23

The [old-timeval component](native-linux-timeval64-values-v1.md) adds one real
HIA export over the entire signed64 nanosecond input domain. Ten model tests,
ten actual-source checks and fifteen semantic witnesses qualify its 2,058-case
corpus. Two byte-identical 6,024-byte objects pass ordinary admission and the
unchanged stack policy with an 11,632-byte standalone requirement. The final
native run passes 4,116 actual calls at two alignments, followed by a separate
saved replay with zero execution. A compiled reference using two exact pinned
Linux function bodies independently agrees on all 1,799 valid-value cases.

The build exposed and repaired a loader check that incorrectly rejected valid
empty GNU hash buckets for a single export. The original failure, the final
80-input graph, complete root/guard observations and thirteen loader controls
are retained in the [complete capsule](../validation/linux-timeval64-native-20261223/README.md).
Clock hardware, gettimeofday, usercopy, compat32 and default-runtime integration
remain open; the component does not change whole-Linux gate statuses.

## Captured openat and continuous native descriptor lifetimes — 2026-12-23

The [ordinary openat host campaign](../validation/native-ext2-typed-openat-host-20261223/README.md)
executes all 225 existing cases through the verified eight-object graph. The
final native campaign and separate saved replay pass complete root/guard checks.
The saved replay adds no subject calls or library loads; its two graph-verifier
decoder processes remain separately recorded. The original 24 host controls,
12 shared loader controls and 12 pure-data receipt controls pass without subject
execution. Complete admission receipts and loader-visible metadata are checked
before loading, and saved mapping/count records and compressed-input read limits
are enforced.

The [continuous lifecycle campaign](native-ext2-typed-openat-v1-lifecycle.md)
passes 105 real exported calls in three 35-step flows, one per 1/2/4 KiB geometry:
three native initializations, 30 captured-path opens and 72 descriptor dispatches.
It covers relative opens through native-created directory descriptors,
read/pread, shared cursors, dup/dup2, close and FD/OFD reuse, EOF and refusal
preservation. All live allocations persist through each flow; the caller writes
only declared request fields and never replaces owner state from an oracle.
Separate saved replay and all 28 lifecycle controls pass. No live FD/OFD remains
at the end of any flow.

The final filesystem total is 330 actual exported calls. Internal provider calls
and earlier repeated campaigns are not added to that total. User-pointer capture,
actual syscall entry, general path/permission/mount behavior, physical grants,
guest runs and default-runtime adoption retain their separate open obligations.

## Full-frame native and owned-getcwd compile closure — 2026-12-21

The [full ordinary-frame campaign](../validation/native-vfs-frame-full-20261221/README.md)
passes **7,004/7,004 actual calls** over six phases, including 5,374 newfstatat
and 761 getcwd fixtures. All three roots and six surrounding canaries are
compared, covering 125,811,936 root bytes and 1,344,768 canary bytes. A separate
reader rechecks every retained call plus the original object-to-final-text
bindings with no execution. The already qualified 32-object image is reused;
new compilation and prelink invocations in this campaign are zero.

The current newfstatat frame oracle is pinned to the updated standalone oracle.
Component-only wrong-number and root-shape fixtures are excluded by exact,
tested classification; an unrecognized exclusion fails closed. The earlier
stale-oracle failure is not relabeled as a successful run. Eighteen additional
tests exercise this binding and the complete 5,374-fixture frame projection.

The [owned-getcwd compilation](../validation/disk-init-getcwd-owned-native-20261221/README.md)
runs the already qualified User-view native compiler twice and obtains identical
131,928-byte objects. The complete 527-file compiler closure and 92 candidate
inputs are retained, with 20 ABI records and 37 external relocations checked.
The saved-report and guarded readbacks add no compiler or candidate calls.

A [structural provider reader](../validation/disk-init-getcwd-owned-provider-binding-20261221/README.md)
reuses all four original provenance verifiers, seals and rereads complete object
bytes, checks direct/transitive ordinary bindings, and refuses old newfstatat
compiler inputs. Its 42 fixture/mutation tests do not establish an actual
current-provider composition. The fresh focused run passes 117 tests across
oracle binding, provider binding, source contracts and build/readback contracts.
The first post-reset attempt failed on two missing recovered source files;
its logs remain retained, and only the successful second attempt receives
focused-test credit. The older 677-test joint run remains its own checkpoint,
not a fresh complete-main regression.

Remaining acceptance work is current-source provider requalification, the
mixed privileged graph, owned-copy and refusal execution, stack/entry wiring
and PC/Q35 guest qualification. These candidates do not replace the parallel
default runtime101 work. No whole-Linux gate is closed by these results.

## Fixed-root getcwd frame regressions — 2026-12-21

The canonical reversible syscall-79 route is retained byte-for-byte from
`1d3c34e796ecff3f18d78bf6d7f0a998d8a4d4cb`. The added 29-test suite executes
its seven relevant HIA functions with bounded source interpretation and checks
complete frame, user and context roots against independent predictions. The
new fixture helper is also wired into the existing native frame host harness.

The complete callback-contract workflow passes **620 tests in 25 suites and
three deterministic author checks**. A separate replay passes **761 source
walks**, comparing **13,637,712 bytes**: 241 successful publications, 112 ERANGE,
62 EFAULT and 346 outer refusals. A fresh Linux reference observes 60 owned-buffer
libc syscall calls, recorded separately from HIA execution. See the
[source-bound checkpoint](../validation/native-vfs-getcwd-frame-20261221/README.md).

The separate [canonical-frame native checkpoint](../validation/native-vfs-getcwd-host-20261221/README.md)
now passes **761 actual machine-code calls**, with the same outcome breakdown,
13,637,712 complete-root bytes and 146,112 canary bytes checked. Two fresh
compilations reproduce one identical frame object. A fresh prelink admission
and link bind that object and 31 retained, immutable dependency objects; this
is not a fresh full dependency build. The complete original trace and input
closure are retained in a hash-bound archive. Saved-trace readback uses the
same oracle and adds no execution or independent semantic-proof credit.

After the owned-frame candidate publication, the complete 620-test callback
workflow passes again. A subsequent joint run of both offline workflows passes
**677 tests in 27 suites and four author checks**, with all 123 bound inputs
unchanged. This adds the candidate's 23 source tests and 34 build/readback
refusal tests. The new build entrypoint requires the existing qualified
User-view compiler and two identical 20-record/37-relocation objects; its
unit-test compiler outputs are explicitly mocked and add no native credit.
See the [build/readback checkpoint](../validation/disk-init-getcwd-owned-build-20261221/README.md).
The candidate is not installed in the default image. Guest integration,
owned-usercopy execution, mutable cwd, mounts and deleted/unreachable
directories remain open; the whole-Linux completion ledger is unchanged.

## Runtime100 default loader retirement — 2026-12-21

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

The [integration contract](native-disk-init-loader-alias-start-runtime.md) and
[complete report package](../validation/native-disk-init-loader-alias-start-runtime-20261220/README.md)
contain the source, image and process identities. The
[targeted CI evidence](../validation/native-disk-init-loader-alias-start-runtime-20261220/ci-compatibility/README.md)
has its own executed assertion-prefix checks. The independently repeated
runtime cache reproduces the same 538 source identities, ordered 100 objects
and both ELF byte images.

The 82-target matrix remains a separate obligation. Its current 75-target
execution attempt passed nine targets before cancellation during
`test-disk-init-fault-stack`; the cancellation record does not identify its
origin. The attempt remains stopped and has no complete-matrix PASS. Its
[pinned Linux reference](../validation/native-disk-init-loader-alias-start-runtime-20261220/linux-reference/README.md)
has two Linux boots and 492 calls, counted separately from the native HIA
campaigns above.

Native callback-dispatch integration is next. Its deterministic adapter and
stack-proof preparation are separate from the qualified runtime100 image.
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

The [integration contract](native-disk-init-timer-activate-runtime.md) and
[complete report package](../validation/native-disk-init-timer-activate-runtime-20261220/README.md)
bind all 529 runtime inputs, both images and actual process outcomes. The
separate targeted CI run passed its current-runtime assertion prefixes.
Complete workflow/matrix execution retains its own qualification.

The runtime100 loader-alias successor is qualified above. The whole-Linux
ledger remains open; retained checkpoint counts below stay attributed to
their original sources and campaigns.

## Retained runtime98 startup qualification — 2026-12-20

The runtime98 checkpoint selects `disk_init_syscall_start_boot.S`,
links the unchanged 97-object prefix plus one closed native HIA startup
coordinator, and uses 25 assembly CALL sites. The coordinator preserves the
GS-before-setup order and complete 64-bit status propagation.

The fresh 98-object build, seven binding/stack campaigns and two complete
fixed disk-init guest campaigns passed: **468 rejection checks, 24 PC/Q35
boots, 616 actual syscalls and 616 completed returns**. Required/configured
stack bytes remain 65,056/65,536 for boot, 16,048/16,384 for fault, and
172,048/262,144 for both syscall exit and callback completion.

The [integration contract](native-disk-init-syscall-start-runtime.md) and
[qualification records](../validation/native-disk-init-syscall-start-runtime-20261220/README.md)
bind this increment's actual source and image identities. The 82-target matrix
and whole-Linux obligations retain their separate status. Its timer-activation
successor is qualified above. Callback dispatch, loader-alias startup and general
task/process semantics retain their own work and evidence. The older checkpoint below retains its own evidence.

## Retained checkpoint and pending integrations — 2026-12-20

The following retained update is bound to published main
[`89c7724ebb024ab33f052d32e7ceaf36306a4610`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/89c7724ebb024ab33f052d32e7ceaf36306a4610).
It supplements the retained source-specific campaigns below.

| Published standalone component | Qualified result | Still outside its qualification |
| --- | --- | --- |
| [Accounting owner](native-task-accounting-owner.md) | Final r2 completes 2,194 native entries, three objects and saved replay; maximum required stack is 23,824/65,536 bytes | Authenticated current-task acquisition, scheduler samples, thread-group/reap accounting, physical usercopy and default syscall routing |
| [Owned getrusage stack-v2](native-task-getrusage-stack-v2.md) | 1,091 subjects and three compiled controls; planner/copyout/frame require 56,272/62,416/65,344 bytes under the original 65,536-byte rule | Real guest copyout, actual integrated caller debt, runtime stack ownership and default syscall 98 |
| [GS/SYSCALL startup](native-disk-init-syscall-start.md) | 144 ordinary-provider subjects, 576 control entries and 12 PC/Q35 boots; four actual SYSCALL entries and two SYSRET returns | The separate runtime98 default-image integration and complete runtime regression |

The accounting owner checks supplied identity and freshness; accepted supplied
records are not proof of live scheduler accounting. The stack-v2 terminal is
compiled and statically bound but is never executed in its ordinary host
campaign. Neither increment grants a complete syscall or whole-system gate.

At the inspected commit, `tools/build_disk_init_runtime.py` still selects
`arch/x86_64/disk_init_boot.S`, requires **97 objects and 26 assembly CALL sites**,
and uses separate GS and SYSCALL setup calls. Runtime98 is a separate
unaccepted integration candidate, not the qualified default image. Object-count
labels in older candidate records below remain tied to their own source
commits and do not identify the new GS/SYSCALL candidate.

The loader-alias-retirement coordinator's 16-file package remains local and
awaiting recovery plus independent integration readback. It is not included
in this published source. The separate local owner-to-getrusage composition
is incomplete and has no qualified host subject campaign. It is excluded
from this published source and all accepted-component counts.

The exact coverage manifest contains **40 IN_PROGRESS and 382 NOT_IMPLEMENTED
syscall rows**, **12 IN_PROGRESS and five NOT_IMPLEMENTED whole-system gates**,
and **three IN_PROGRESS and 344 NOT_IMPLEMENTED source-family rows**. The
three partial families are `drivers/block`, `drivers/virtio` and `fs/ext2`.
All 422 syscall, 17 gate and 347 family obligations remain incomplete.
The complete tree contains 440 `src/` .hepta paths and 41 non-HIA target paths
under the existing suffix filter; these static counts do not replace a full
closure-check execution.

A later read-only GitHub observation records
[run 50617949873](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50617949873)
as completed/success at `9a8eac1a96b0b092362e0d26f770f189b6423386`.
The separate 82-target
[run 50422014620](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50422014620)
is completed/cancelled at `61aaef44a4035141cdaa0827238610fbf999b045`.
The former is exact-source owner-v2 execution evidence; the latter supplies
no complete-matrix PASS. Runtime97's earlier 27 focused campaigns keep their
separate successful receipt. Neither observation grants execution credit to
this later published source.

## Process accounting components integrated on 2026-12-20

The [accounting main campaign](../validation/native-task-accounting-main-20261220/README.md)
qualifies CPU-time values (323 calls), adjusted snapshots (209) and resource
values (142) at source `0bf8c766df5974bebd556a43f0a16ec6574433c7`.
All three independent saved verifications passed.

The [getrusage composition](../validation/native-task-getrusage-values-step-20261220/README.md)
qualifies 223 native calls at `c70f75c6e3fdbd4ab734086ff89b016d9cefc088`:
211 production entries and 12 controls. The two-object, four-export graph has
a measured standalone stack requirement of 23,296/65,536 bytes.

The [wait4 composition](../validation/native-task-wait4-rusage-step-20261220/README.md)
qualifies 1,958 native calls at `6f86ea0d0634414f148a0f3b921b337b2a48580e`:
1,926 production entries and 32 controls. The four-object, nine-export graph
requires 40,336/65,536 standalone stack bytes. Its earlier interrupted
18-entry prefix is retained separately and excluded from the 1,958 count.
Both new saved verifications passed with zero additional calls.

Main preserves the exact 206-file union of the two new source closures and
the unchanged 97-file accounting integration gate. The default runtime source,
root Makefile and runtime workflow bodies are unchanged by these imports.
Complete archives retain source copies, producers, compiled artifacts, original
observations, command results and saved replay. These ordinary-buffer components
establish selection, staging and publication behavior. Current-task sampling,
scheduling, wait blocking/wakeup, user copyout and default syscall paths remain
open; no complete syscall or whole-system gate is marked accepted.

## Historical main qualification and component-branch scope

Main source `9560c8d8749f97778419fe5cd3d1002035f1d492` passed the complete
**79-target runtime matrix** in the earlier [run 49731462142](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49731462142).
The [retained receipt and readback](../validation/exit-publication-full-matrix-8180-20261216/README.md)
bind that same exact source SHA to **89 native objects**, 88 preserved
predecessors and 430 source inputs. Main was promoted to that qualified SHA.
New jobs triggered by the main push have separate completion requirements;
this record does not claim that those reruns or all other main jobs passed.

The 89-object graph includes the original HIA fault and terminal-exit publishers.
Its first-entry fault and terminal-exit stack proofs retain their bounded
contracts. Complete ordinary callback/IRET return qualification, general fault
recovery, nested entry and general Linux process semantics remain open.
The 87-object / 71-target results below are historical receipts attributed to
their original source commits; their counts are not new execution credit.

The separate `codex/hia-shared-vm-8180` component branch at
`126b8ea6b2a41528c1f13c7352194abd2fbd2e51` adds [heap prerequisites](native-disk-init-brk-components.md)
and an inactive [shared VM coordinator](native-disk-init-shared-vm-coordinator.md).
The initializer, plan/finish, combined-owner validator and exact heap shadow
have bounded ordinary-buffer receipts. The publisher's receipt covers native
compilation, text binding and standalone stack analysis. Coordinator source
checks and the [static component-stack gate](native-disk-init-shared-vm-component-stack.md)
do not establish transaction execution. The exact source at `126b8ea6` has now
passed [native compilation and the ten-object static stack gate](../validation/shared-vm-components-8180-20261216/coordinator-compile-static/README.md):
all three component entries fit their intended existing stack budgets under
the unchanged policy, with zero subject entries or native-library loads.
Actual external caller debt and runtime qualification remain open. These additional shared-VM/heap
components are not part of main `9560c8d`; main retains its earlier standalone
brk plan/finish component. Physical zeroing/publication/transfer, real syscall 12,
process binding and complete caller/runtime qualification remain open.

The component-branch [coverage ledger](../compatibility/coverage.json) marks
`brk` as `IN_PROGRESS` for this bounded component preparation: **39 syscall
rows are in progress and 383 are not implemented**. No complete syscall
obligation is accepted. The older main ledger at `9560c8d` still has 38 and 384;
these source-specific classifications do not mean that all related HIA code
is absent or that a completed syscall is available.

All **17 whole-system gates, 422 x86 syscall-table rows and 347 source-family
obligations** remain pending as complete obligations. The 422 rows are 339
common, 47 native-64 and 36 x32-specific entries, with 386 distinct names;
the x32-specific entries do not enumerate the complete x32 ABI. These inventories
are not completion percentages or an exhaustive count of remaining behavior.
`inventory_complete=false`, `full_rewrite_complete=false`, and full Linux
acceptance remains **HOLD**.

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
operations, zero usercopy transfers and zero guests. Actual TLS ownership,
the mixed privileged native prelink gate, default syscall 158 and full runtime
integration remain pending. The default runtime at this component's source checkpoint was the qualified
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

The [normal SET component](native-x86-tls-set-commit-normal.md) now has a
fresh independent [CI qualification](../validation/kernel-tls-set-ci-b40130b-20261214/README.md).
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
**8,583 output files**. This [main adoption](../validation/tls-set-commit-main-adoption-20261214/README.md)
preserves all 52 existing project input blobs and adds the 16 remaining ones
unchanged. The separately attributed [local PASS](../validation/kernel-tls-set-local-b482eca-20261214/README.md)
and [both original failed attempts](../validation/kernel-tls-original-failures-20261214/README.md)
remain intact; their execution counts are not added to the CI campaign.

This qualifies the bounded normal CPL0 component under its explicit kernel-GS,
IF/DF and exclusion assumptions. Trusted task ownership, cache/plan consumption,
default `arch_prctl(158)`, asynchronous observers, fault recovery and real hardware
coverage remain unfinished. This component's source checkpoint used the qualified
87-object runtime; full Linux acceptance stays **HOLD**.

## Qualified normal native TLS base commit

The [HIA base-commit component](native-x86-tls-base-commit-normal.md)
has passed separately attributed local and independent CI campaigns. CI source
`d2281232` performs **two PC/Q35 boots and 256 actual HIA entries**:
**64 applied writes** (32 SET_FS and 32 SET_GS) and **192 normal refusals**.
The gate compares 512 before/after hardware observations, 114,688 backing-buffer
bytes and 65,536 guard bytes. It includes 32 same-allocation receipt reuses;
an old APPLIED receipt survives all 192 refusals and authorizes zero failed calls.

The complete fixture requires **19,408/65,536 stack bytes** under the unchanged
threefold-plus-4,096-byte reserve policy. All **37 CI source inputs** and
**103 artifact files** were reread. The [original CI receipt](../validation/x86-tls-base-commit-ci-20261214/README.md)
and [complete original CI archive](../validation/x86-tls-base-commit-ci-artifact-d228-20261214/README.md)
are retained; root independently downloaded and verified all 142 archive members.
This [main adoption](../validation/tls-base-commit-main-adoption-20261214/README.md)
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

The [HIA raw-argument planner](native-task-wait4-plan-host.md) is retained
with its [independent CI](../validation/task-wait4-plan-ci-20261214/README.md) and
[complete local receipts](native-task-wait4-plan-local-evidence.md).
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
to this execution count. The earlier [ordinary comparison](native-task-terminal-wait-linux-reference.md)
and its original evidence retain their separate attribution.

This qualifies raw request interpretation and private planning. Default
`wait4(61)`, actual task termination, scheduler block/wakeup, resource reclamation
and user copyout remain unfinished. This component's historical runtime context is the
87-object checkpoint below; full Linux acceptance remains **HOLD**.

## Qualified normal native TLS snapshot

The [standalone HIA snapshot](native-x86-tls-snapshot-normal.md) is now retained with its complete source,
original local archive and two independently attributed CI runs. The latest
[isolated-checker qualification](../validation/x86-tls-snapshot-ci-isolated-20261214/README.md)
at `1292c7c8` performs two normal PC/Q35 boots and **128 actual HIA entries**:
**32 successful snapshots** and **96 normal shape refusals**. It captures FS_BASE,
inactive user GS_BASE and the visible FS/GS selectors in the caller-owned
32-byte result. All calls use the fixture's stated CPL0, kernel-GS-active and
IF/DF-clear preconditions.

The gate compares 256 before/after hardware observations and retains the exact
1,836-byte original subject text. The complete fixture needs
**10,384/65,536 stack bytes** under the unchanged threefold-plus-reserve rule.
All 25 current source inputs and 89 artifact files are reread; the main adoption
[checks those 25 exact Git blobs](../validation/tls-snapshot-main-adoption-20261214/source-closure.json).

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
[its source-bound evidence](../validation/hia-compact-main-186-failure-20261214/README.md).

Independent [compact CI](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961685)
now passes 204 ordinary calls and reproduces the complete 218,668-byte released
lock byte for byte, including all 53 frozen source inputs. Independent
[typed-buffer CI](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49359961646)
passes all four compiler generations, 37 original objects, 745 ordinary calls,
seven compiler refusals and the three accepted/five refused static stack cases.
Its full closure contains 68 inputs and 630 artifacts. A separate fresh
[local qualification and complete archive](../validation/kernel-buffer-isolated-a8dad-local-20261214/README.md) also passes;
local and CI counts are not added together.

All original HIA compiler bytes, published locks and capacity/stack policies
remain unchanged. The full runtime workflow retains the running ref's job on
later pushes, so an in-flight exact-source qualification is not canceled.
The 87-object checkpoint below is historical; the current main qualification
is identified above. The separate 98-object integration needs its own evidence.

## Historical main 87-object revalidation

Main source `cc58073ab279f8ad483cfa2938867a76d5f2f04d` has now completed
all **71 runtime Make targets** and the following **9,762-call** positional-provider
gate. The [complete main log and original receipt](../validation/runtime87-main-cc58073-20261214/README.md)
bind **87 native objects**, **86 preserved predecessors**, **64 VM dependencies**
and **406 source inputs**. This is a new execution of that exact main source.
Its separate workflow metadata snapshot contains 44 completed successful runs.

The 2,428,000-byte image has SHA-256
`d76c78aba7e085125d89c64ae3cf592641620a7225e207f2337d77f6c9e37f8f`.
It requires **65,056 of 65,536 boot-stack bytes** under the unchanged
**3x plus 4,096-byte reserve** policy. Paging-start retains 201 coordinator
entries, 17 compiled normal-return controls and 62 image-binding controls.
The earlier [source checkpoint](../validation/paging-start-runtime-20261214/README.md)
at `ade4a88994329d67cfa590b4397501e364fc8934` and its 405-input
receipt remain separately attributed; the complete image bytes are identical.

The [component integration at 186f959](../validation/component-integration-20261214/README.md)
added the standalone components below while retaining the 87-object runtime.
Its canonical-checker change caused the compact failure recorded above.
The isolation repair restores the released canonical checker and the original
exec-image and terminal/wait checker input. Historical component receipts remain
attributed to their original source commits.

## Newly integrated standalone HIA components and Linux references

| Component | Observed qualification | Scope retained |
| --- | --- | --- |
| [Read-only kernel selectors](native-hia-kernel-segments.md) | Four identical native compiler generations; 128 HIA selector reads and 256 independent oracle reads; 35 old objects preserved | Selector reads only; no base write or task-switch qualification |
| [Typed kernel-buffer profile](native-hia-kernel-buffer-qualified.md) | Four identical 912,902-byte native compilers; 27 ordinary subjects, 745 calls; 37 predecessor objects preserved; 66 source inputs and 628 artifact files read back | Export-only contract7 with fully allocated buffers; no mixed-profile composition or default TLS authority |
| [Exec-image private plan](native-disk-init-exec-image-plan-host.md) | 3,336 ordinary calls; 7 objects, 16 ABI records, 10 relocations, capacity24; maximum standalone stack 49,648/65,536 | File snapshot, ELF metadata, layout and pages composed into a private plan; no live image replacement |
| [Normal terminal event and wait plan](native-task-terminal-wait-host.md) | 5,678 ordinary calls, including 32 original witnesses and 32 compiled controls; 1 object, 4 ABI records, no relocations; maximum stack 32,752/65,536 | Serialized logical event publication and single-consumption plans; no actual task termination, scheduler block/wake or default wait4 |

The kernel-buffer [complete committed local archive](../validation/kernel-buffer-local-423908b/README.md)
contains all 665 members, including the original compiler binaries, objects and
qualification traces. Its independent [successful CI](../validation/kernel-buffer-ci-20261214/README.md)
is attributed to `423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`.
Counts from local and CI runs are not summed as additional coverage.
The [source-closure inventory](../validation/component-integration-20261214/source-closure.json)
records every preserved project input and the explicit checker delta.

Two independently archived normal Linux references use the pinned Linux 7.3.4
commit on PC and Q35. The [TLS reference](../validation/arch-prctl-normal-linux-20261214/README.md)
records **812 Linux arch_prctl calls**, **160 HIA plan calls**, **160 HIA validation
calls** and **648 HIA selector reads** across the two guests. Its separate host
run is not included in those guest counts. The [wait reference](../validation/process-wait-normal-linux-20261214/README.md)
records **128 forks, 384 wait4 calls and 128 normal child exits**, with complete
status and guard observations; this reference executes no HIA owner.
These observations add no default HeptaKernel TLS or wait4 syscall qualification.

The separate [98-object candidate failure](../validation/runtime98-ecda-failure-20261214/README.md)
is retained exactly: 41 matrix targets passed, one failed on the removed
`paging_reload_arguments_site` name, and 55 lack completion evidence.
That checkpoint recorded candidate `714ab7997fd5f64596843139509744251c3f663d`
as requiring a new complete run before any replacement of its qualified main runtime.
All **17 whole-system gates**, **422 x86 syscall-table rows** and **347
source-family obligations** remain pending. Full Linux acceptance remains **HOLD**.

## Released compact borrowed-view compiler

The [released compact profile](native-hia-compact.md) at
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07` reproduces four
867,375-byte native executables and its complete measured lock in
**released mode**. All 53 source inputs match the candidate qualification.
The run passes **204 ordinary subject calls**, **24 native compiler-entry
calls**, 15 paired frame observations, 61 source refusals, 22 capacity cases,
six metadata controls and seven compiler controls. Its 144 original-provider
admissions are derived from the admitted graph, not an instrumented import
counter.

The [complete evidence](../validation/hia-compact-released-20261214/README.md)
includes the actual downloaded artifact, exact lock bytes and validator report.
All 17 predecessor locks and the 10,000-instruction compiler ceiling are
preserved; the observed successor uses 9,991 instructions. Main requires the
frozen lock and uses an independent workflow/ref concurrency group. This
compiler integration preserved its qualified 87-object runtime checkpoint.
Consumer image stack bounds and guest behavior require their own validation;
this host result adds no Linux acceptance credit.

## Qualified standalone HIA NONBLOCK owner

The [ordinary owner campaign](native-disk-init-nonblock-host.md) at
`506516d3af60f22a36f3b9a797a5c1bb312c3b2c` passes **36,459
original owner entries**, **27 compiled normal-return controls** and
**16,396 original-router calls**. Its independent Linux reference completes
604 fresh fixtures and 1,208 explicitly tested calls. The complete 87,424
saved records and 85,789 guarded-root blobs pass replay without adding
execution credit.

The graph has 24 objects, 55 ABI records and 36 relocations under the
unchanged capacity-24 gate, preserving all 23 original router objects. Its standalone
stack requirement is **23,680 of 65,536 bytes**. The
[actual CI receipt and complete log](../validation/nonblock-host-20261214/README.md)
keep privileged calls and guest executions at zero. Main's standalone
workflow now covers its source dependencies on main, pull requests and
manual runs. That addition preserved the qualified 87-object image;
the separate 96-object runtime still requires its complete matrix and
callback-stack qualification.

## Qualified standalone HIA callback completion

The [ordinary completion component](native-disk-init-callback-finish.md)
now has an independent completed main run at
`84d9f2833b1a9f72898c668914f0ad47a4a13c52`:
**1,216 unmodified calls plus 32 compiled normal-return controls = 1,248**.
Its complete frame and unaffected runtime state remain preserved.
The graph has one object, one ordinary ABI record, zero relocations and
capacity24; the standalone stack requirement remains **10,816/65,536**.

The [new main originals](../validation/callback-finish-main-20261214/README.md)
retain the complete job log and exact receipt from run49293925220.
Independent saved-trace replay compares 838,684 payload bytes and
319,488 guard bytes and adds zero calls. The
[earlier source run](../validation/callback-finish-20261214/README.md) and
[original artifact/dependency audit](../validation/callback-finish-main-promotion-20261214/README.md)
remain separately attributed. Their calls are not added to this run.

At that source checkpoint, main retained its 87-object runtime. This host qualification
does not establish intermediate publication order, pointer provenance,
architectural syscall return or the later runtime98 image.
The new main archive identity is observed in both the API and uploader log;
its ZIP members have not been independently reread for this evidence.

## Qualified standalone brk and exec descriptor plans

Two independent source qualifications now have complete ordinary-host CI receipts.
The subsequent [main revalidation](../validation/brk-exec-fd-main-20261214/README.md)
at `cc58073ab279f8ad483cfa2938867a76d5f2f04d` also passes:
**5,695 brk calls and 2,671 exec-FD calls**, each under its original fixed
standalone gates. These are separately attributed runs, not added coverage.

The original component inventory is:

| Component | Original graph and controls | Standalone stack requirement |
| --- | --- | --- |
| [brk plan/finish](../validation/brk-plan-ci-20261214/README.md) | 5,657 original entries plus 38 compiled controls; 1 object / 2 ABI records / 0 relocations | 28,624 / 65,536 bytes |
| [exec FD prepare/validate](../validation/exec-fd-plan-ci-20261214/README.md) | 2,635 original entries plus 26 caller controls and 10 normal provider fixtures; 2 objects / 4 ABI records / 1 relocation | 34,768 / 65,536 bytes |

The exact successful sources are `e7e0c2a0fbca21e73b52b8b4308770d018f88abd`
for brk and `876cfed1ab674a11cde9c1d4ffbdbb2b1f75fe5c` for exec FD.
The [brk integration](../validation/brk-plan-ci-20261214/main-integration.json)
preserves all 164 existing dependency blobs and adds nine component files.
The [exec FD integration](../validation/exec-fd-plan-ci-20261214/main-integration.json)
preserves all 165 existing host dependency blobs and adds six host-input files
plus the separately bound successful workflow. The complete original logs and
receipts are retained; source PASS is not an execution of this main integration.

The [brk component](native-disk-init-brk-plan.md) validates private
plans and logical state transitions in a bounded 64-page profile. A zero backend
outcome is a trusted future-coordinator input, not a physical commit receipt.
The [exec FD component](native-disk-init-exec-fd-plan.md) prepares and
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

The [ordinary component](native-disk-init-arch-prctl-plan.md) at
`a4f9ea36a1db58ed3b6886fc075da3bf2b9915e8` completed
[run 49307184327 / job 151714684963](../validation/arch-prctl-plan-20261214/README.md)
with **2,780 native calls**: 558 planner and 2,222 read-only validator entries.
The 1,664 data freshness controls are included, and independent trace replay
adds no native calls. One object, two ABI records and zero relocations retain
capacity 24. Complete export bounds of 7,464 and 7,496 bytes give a maximum
7,504 bytes with the call return; the unchanged threefold-plus-4,096 policy
requires **26,608 of 65,536 standalone stack bytes**.

The strict final recorder passed with an empty checkout, both upstream pins,
179 tracked source blobs and 183 host artifacts verified. The integration
[inventory](../validation/arch-prctl-plan-20261214/main-integration.json)
compares the exact successful source closure: all 164 existing main inputs are
identical and all 15 new files use the qualified blobs. The earlier failed
checkout-status run remains a failure; the new source PASS is not an execution
of this main integration.

The fixed four-level planner handles only SET/GET FS and GS. SET binds the
Linux low-32-bit option and full address, and GET records a pending eight-byte
copyout. Full snapshot/request recomputation rejects stale private plans.
Inactive user GS uses KERNEL_GS_BASE; this does not implement safe live selector
changes. Authoritative selector/base capture, task ownership, hardware commit,
GET copyout and error handling, default syscall 158 and architectural return
remain open. Actual arch_prctl calls, register accesses and guest executions
are all zero. Runtime qualification is false and full Linux acceptance is
**HOLD**; no whole-system, syscall or source-family obligation is closed.

The separate [main FS/GS revalidation](../validation/arch-prctl-plan-main-20261214/README.md)
at `cc58073ab279f8ad483cfa2938867a76d5f2f04d` passes the same
2,780-call campaign, 179 source inputs, 183 artifacts and strict clean-checkout
gate. Its original log is retained separately; this is no new hardware or
default-syscall qualification.

## Qualified pinned common-entry and linked-IO regression

At main `84d9f2833b1a9f72898c668914f0ad47a4a13c52`,
[run49293925210](../validation/linux-vfs-combo-main-20261214/README.md)
completes the unchanged **six-case guest campaign** with the explicitly
selected pinned Linux7.3.4 reference: two positive PC/Q35 guests and four
existing detected controls. The positive totals are **142 raw captures,
38 native copy calls, 38 native Linux-IO calls and 142 high32-number calls**.
The worker and outer wrapper print one receipt twice; this is six guests.

The [reference configuration repair](native-linux-vfs-combo-reference-fix-20261214.md)
preserves the original HIA target, ELF, expected results and controls.
The retained complete job log includes the successful reference/build and
campaign receipts. The archive API and upload log agree on artifact16754768818,
23,113,303 bytes and its SHA256. Independent ZIP-member readback remains
separate from the completed CI execution. This run does not qualify the
runtime96/97/98 full matrices or default-runtime execve59.

The [historical failure](../validation/linux-vfs-combo-failure-20261214/README.md)
and its [downloaded original artifact](../validation/linux-vfs-combo-artifact-read-20261214/README.md)
remain failed evidence at `c140549`. The precise internal SIGILL branch is
still unknown; the new configured run does not establish that old cause.
The [reference-only recovery](../validation/linux-vfs-combo-reference-recovery-20261214/README.md)
also remains separately attributed.

## Default-runtime functional blockers

The [source-bound functional audit](../validation/linux-functional-gap-audit-20261214/README.md)
identifies the next integration work: process-owned execve59, brk12 and
arch_prctl158, followed by process creation/wait, mutable filesystem
namespaces and socket readiness. Existing bounded providers and vector/FD
logic are retained as the starting point. A successful ordinary plan does
not establish a live process transition.

The [process lifecycle audit](native-process-lifecycle-integration-audit.md)
binds 62 current repository files and three fixed Linux primary sources.
Default exit terminates the single task; parent-visible terminal events,
exclusive reaping, real block/wake and a compatible context-transfer contract
remain absent. The audit assigns no native or guest execution credit.

The [97-object candidate failure](../validation/nonblock-runtime97-failure-20261214/README.md)
is retained as a completed failed run. Its first failure is the host model's
append assertion (`-28` versus expected `13`), not an observed guest return.
The separate 98-object candidate includes the fixture repair but still needs
its complete runtime matrix before promotion. The [initial selector CLI failure](../validation/kernel-segments-cli-failure-20261214/README.md)
also remains recorded at its original source.

All **17 acceptance gates, 422 syscall-table rows and 347 source-family
obligations** remain within the complete Linux target. These inventories
are not completion percentages. Full Linux acceptance remains **HOLD**.

## Retained qualified 86-object anonymous-init coordination

The [completed checkpoint](native-boot-coordination-86-20261213.md) at `a6f491f`
passes the complete 69-target runtime matrix and separate 9,762-call
positional-provider gate. All three associated workflows and both artifact
uploads complete successfully. The exact runtime image, 137 structured
observations and full job log are retained in the checkpoint.

The HIA anonymous-init caller preserves all 85 predecessor objects and the
original 64-object VM layer. The host campaign passes 107 original-caller
invocations, including 96 controlled imports and 11 shape refusals, plus
16 compiled normal-return controls. These host observations have no original
privileged-provider execution credit. The image binding rejects 71 changes.

All retained guest campaigns run on this candidate. Its synchronous stack bound
remains 20,320 bytes and required capacity 65,056 of 65,536 bytes. No separate
exception-stack or Linux-wide qualification is inferred from this result.
No whole-system gate or syscall-table obligation is promoted.

## Retained 86-object first-entry exception-stack capacity

The [independent IST1 proof](native-disk-init-fault-stack.md) at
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

The [independent static baseline](../validation/syscall-exit-stack-baseline-20261214/README.md)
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

The [native compression provider](native-sha256-compress.md) at `6269aa2`
passes **404 original native invocations and 28 compiled controls**. The campaign
compares 26 complete messages with hashlib and checks arbitrary initial chaining
states, complete roots, guards, shape refusal and saved trace replay.
Its one-object ordinary graph retains the capacity-24 gate and a measured
standalone stack requirement of 29,152 within 65,536 bytes.

[Exact logs and archive identities](../validation/sha256-compress-20261213/README.md)
are committed. This component does not enter the qualified boot image; the
separate digest qualification is recorded below; streaming remains pending. No Linux crypto-interface, guest or whole-kernel acceptance is
inferred from this host result.

## Qualified standalone HIA SHA-256 digest

The [one-shot native digest](native-sha256-digest.md) at `352df88`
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

The [exit publisher](native-disk-init-exit-publish.md) at `61f7884`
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

The [callback observer](native-disk-init-callback-observe.md) at `649d8f5`
passes **1,330 original entries**: 1,326 normal returns and four existing
publication-order fault observations. Thirty-six compiled source variants add
36 normal returns and four existing order observations. The measured total is
**1,370 entries, 1,362 normal returns and eight order-fault observations**.
The one-object ordinary graph has one ABI record, no relocations and capacity
24; its standalone stack requirement is **10,864 of 65,536 bytes**.

Complete logs, source identities, raw receipts and artifact identities are
[retained](../validation/callback-observe-20261214/README.md).
This host result establishes the observer's bounded publication contract.
Actual architectural entry, captured-frame and RSP provenance, physical root
ownership, callback stack, ordinary user return and runtime qualification
remain separate obligations for this component. The current main qualification
is recorded above.

## Qualified standalone HIA fault-record publication

The [ordinary supplied-buffer publisher](native-disk-init-fault-publish.md)
at `c776f23d88373be175cdbe663cd79b9ac6ba2dc9` passes **446 original
entries**: 421 admitted-shape diagnostic returns and 25 shape refusals.
Its **32 compiled normal-return controls** bring the total to **478 native
entries**. The one-object graph has one ABI record, zero relocations and
the unchanged capacity 24; standalone required stack is **10,768 bytes**.

The [complete evidence](../validation/fault-publish-20261214/README.md)
binds the source, original log, complete-root replay and artifact identities.
In that standalone campaign, actual architectural fault entries,
control-register reads, privileged host calls and guest executions are zero.
Those observations do not establish intermediate publication order or physical
provenance. First-entry fault-path and runtime integration are covered only by
the separately bound current main campaign above; general fault recovery and
nested entry remain unqualified.

## Qualified native boot-call compiler and standalone coordinators

The [released boot-call compiler](native-hia-bootcall.md) at `29fdf8c`
reproduces four identical 891,325-byte native compiler generations and its
reviewed release lock. The 72-input source closure retains all 17 previous
compiler locks. Qualification passes 24 original arithmetic probe entries
and six compiled normal-return controls, 152 source refusals, 16 capacity cases,
73 metadata checks and 22 symbol-adaptation checks.

The [three coordinator host campaigns](../validation/privileged-boot-coordinators-20261214/README.md)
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

The [observed archive](../validation/evidence-archive-observed-20261214/README.md)
retains six original successful-run ZIPs, totaling **1,115,179,398 bytes**,
plus their reviewed manifest in a GitHub draft release. Download byte counts
and SHA-256 digests were checked before upload; a separate API readback matched
all seven uploaded assets. The draft remains unpublished.

The retained scopes are the qualified 86-object runtime and QEMU, its
first-entry IST1 proof, SHA-256 compression, one-shot digest and exit publisher.
Archival adds no execution or whole-Linux acceptance credit. Newer candidate
and callback artifacts retain their own receipts. Full acceptance remains
**HOLD**. [CI execution scope](ci-execution-scope.md) preserves the main
and pull-request gates while avoiding unrelated feature-branch campaigns.

## Retained qualified 85-object boot coordination

The [completed checkpoint](native-boot-coordination-20261213.md) at `72b5abe`
passes all 67 ext2/VFS runtime Make targets and the separate 9,762-call
positional-provider gate. The complete job and both native/emulator archives
finished successfully. The exact source, 126 structured log observations,
archive identities and expiry are retained in
[the CI observation](../validation/native-boot-coordination-20261213/85-object-runtime.json).

Initial stack, user-context and ELF-page sequencing use new HIA callers while
preserving their original complete providers. Host campaigns pass 127, 341 and
178 calls with 6, 8 and 14 compiled controls; runtime binding campaigns reject
39, 44 and 62 altered inputs. The whole-image synchronous stack bound remains
20,320 bytes and its required capacity remains 65,056 of 65,536 bytes.

The full regression retains actual default/read-only/process/timer/PMM/anonymous
memory/mprotect/fault and owned-buffer syscall campaigns. Results remain scoped
to this exact 85-object candidate. Later candidates do not inherit its execution
credit. No whole-system or syscall-table obligation is promoted to verified.

## Retained 82-object native init-file and ELF startup coordination

The default boot now invokes the [HIA exec-start coordinator](disk-init-exec-start-runtime.md)
to sequence the original fetch and preparation providers. The assembly caller
passes three disjoint roots, tests the returned class, consumes the complete
published failure diagnostic and advances to phase 8 only after success.
The existing request locations, resident roots and hardware permissions remain
bound by the linked-image verifier.

The [runtime checkpoint](../validation/disk-init-exec-start-runtime-summary.json)
passes 22 actual PC/Q35 boots on one 82-object image: 12 default boots with
308 complete returns and ten init-file refusal boots with zero user returns.
The new caller preserves the complete 81-object prefix and 2,305,104 bytes.
All 374 frozen source/snapshot pairs were reread. The six-object component
retains its five original providers and binds all six native text regions in
both ELF formats.

The actual gates reject 53 new binding corruptions, 32 memory-admission receipt
changes, seven memory-start receipt changes and 48 stack-control changes.
The exact-image synchronous stack bound is 20,320 bytes; the unchanged policy
requires 65,056 within 65,536 bytes, leaving 480 bytes. The 168 prior standalone
calls are retained with zero new host credit. General execve, remaining
privileged boot coordination, scheduling, SMP and full Linux acceptance stay
open.

## Retained owned descriptor CLOEXEC ioctl checkpoint

The [owned caller](ioctl-cloexec.md) now routes `FIOCLEX` and `FIONCLEX` to the
existing native HIA descriptor owner. It restores the three private request
words and preserves the complete result. The selected descriptor flag changes;
alias flags, shared OFD state and file contents retain their independent roles.
The argument pointer is ignored, as required by these two ioctl commands.

The [checkpoint](../validation/owned-ioctl-cloexec/summary.json) at `853eedef` passed
eight PC/Q35 boots with 344 complete syscall returns, 96 ioctl returns,
64 CLOEXEC commands and 48 successful flag changes. It observes 128 explicit
`F_GETFD` results and 144 actual Linux comparisons. Independent saved-record
replay checks all eight boots and all 396 guest input snapshots; it adds zero
execution credit and does not claim a complete kernel-state dump after every
guest call.

The complete 81-object build preserves all 80 predecessor objects and
2,184,968 bytes against the saved accepted `9483689` originals. Only the
120,136-byte usercopy caller changes. All 369 native source inputs and
snapshots match the baseline plus reviewed edits. The synchronous stack bound
is 20,032 bytes, requiring 64,192 of 65,536 reserved bytes. The ordinary graph
inventory is `[32,8,4,2,1,21,2,3,5,5]`; two actual stale-inventory controls are
rejected. Earlier temporary-host raw outputs were lost and are excluded from
this fresh desktop execution total. General ioctl, O_NONBLOCK runtime adoption,
exec-after-CLOEXEC, scheduling and SMP remain unqualified.

## Retained standalone exec-start component

The [init-file coordinator](disk-init-exec-start-component.md) now passes a fresh
168-call host campaign: 54 calls through real providers and 114 through controlled
providers. Its six-object graph contains eleven ABI records and six external
calls; all five original objects and 103,496 bytes remain identical. Independent
replay verifies every complete-root and guard observation, including separate
ext2 decoding of 46 non-busy real-disk cases.

The accepted campaign records 658 guarded-root blobs and 23 model ELF payloads.
The earlier recording failure has zero calls; the earlier complete campaign with
an inaccurate blob-category label is retained separately and is not added to the
accepted 168-call count. That standalone campaign adds no guest credit.
Its stack projection requires 65,056 of 65,536 bytes, with 480 bytes of margin;
the actual linked-runtime proof and 22-boot campaign are recorded above.
Full acceptance remains HOLD.

## Independent shared-OFD Linux reference

The [new reference](native-ofd-flags-linux-reference.md) passes 604 fixtures per
execution: 1,208 tested host calls and 2,416 tested calls in pinned Linux 7.3.4
PC/Q35 guests. All complete buffer/file effects and selected three-phase
descriptor/OFD/cursor observations agree; sixteen corruption controls reject
altered records. This establishes a comparison target for O_NONBLOCK/O_APPEND
work, with zero HIA calls and no change to whole-system acceptance.

## Retained native memory-admission checkpoint

The default boot now calls `native_disk_init_memory_admit` to publish phase 1,
increment the wrapping memory-call counter, copy the 32-byte boot request,
invoke the original admission provider and publish its full 64-bit status.
Assembly retains RSP capture, the three root arguments and the existing
nonzero-result refusal branch. The startup view excludes the active stack.

The [runtime checkpoint](../validation/native-disk-init-memory-admit-20261213/runtime.json)
at commit `9483689` passed 22 PC/Q35 boots and 924 completed syscall returns
on its 81-object image. All 80 predecessor objects and 2,296,960 complete object
bytes remain identical. All 369 frozen inputs and their snapshots match the
reviewed source; the added caller matches its qualified standalone object.
The 10-boot memory campaign produces 616 returns, and the 12-boot baseline
produces 308. The suites retain both successful admission and low-memory,
module, loader and layout refusals.

The 32 new binding controls, seven preserved memory-start receipt controls
and 48 unchanged stack controls pass. The exact-image synchronous stack
bound remains 20,032 bytes, requiring 64,192 of 65,536 reserved bytes. Prior
191 standalone caller executions and 51 separate provider comparisons are
retained without new host credit. The ELF32 metadata-selection failure,
incomplete ENOSPC rebuild and missing fixture-tool environment each retain
zero guest credit. General memory management and whole-Linux acceptance
remain unqualified.

## Retained native PMM and first user-memory claim

The preceding checkpoint adopted `native_disk_init_memory_start` for PMM
publication, the first user-memory claim and both complete status/counter records. Its
80-object image preserves all 79 predecessor objects and 2,290,992 complete
object bytes. All 364 frozen runtime source inputs and their snapshots were
re-read; the caller object matches the previously qualified standalone caller.

The [runtime checkpoint](../validation/native-disk-init-memory-start-20261213/runtime.json)
passes 22 fresh PC/Q35 boots and 924 completed returns: 10 memory boots with
616 returns, plus 12 baseline boots with 308 returns. Eight memory boots
allocate six pages each; two 8 MiB boots refuse before PMM execution. Seven
predecessor-receipt controls and 48 unchanged stack controls pass. The exact
80-object image retains the 20,032-byte synchronous stack bound and requires
64,192 of 65,536 reserved bytes. Previous standalone host calls are not counted
again. General memory management, runtime reclamation, SMP and scheduling
remain unqualified.

## Retained owned-ioctl ENOTTY boundary

The preceding 79-object image translates only the retained FIONREAD owner's
unsupported-command sentinel to full-width ENOTTY in the outer ioctl stage.
The owner object and independent owner oracle retain their original result;
other EOPNOTSUPP paths are unchanged. Error precedence and complete four-byte
output admission remain in place. The [checkpoint](../validation/owned-ioctl-enotty-runtime-summary/README.md)
records 381 focused and 582 retained native caller cases, eight focused boots
with 274 returns and eight retained RWF boots with 246 returns. Focused guests
observe 52 ENOTTY and 60 EFAULT returns; RWF guests retain ten -95 returns.

All 78 other native objects and 2,173,848 complete object bytes are unchanged.
All 359 published runtime inputs match the frozen candidate; Make and CI now
resolve component report paths from their authoritative roles. The image's
20,032-byte synchronous stack bound and 64,192-byte budget within 65,536 bytes
remain unchanged. The full campaign was rerun after reset; the lost earlier
campaign is historical and contributes no fresh execution credit. General
ioctl coverage and full Linux acceptance remain open.

## Retained standalone PMM qualification

`native_disk_init_memory_start` coordinates the retained PMM initializer and
first user-page claim. Fresh qualification passes 225 real-provider and 400
controlled-provider configurations. All four provider objects are unchanged;
the new caller contributes 4,070 native text bytes in a five-object graph.
The source was reconstructed after reset and qualified again; historical
lost execution outputs contribute no current pass credit.

The [component summary](../validation/native-disk-init-memory-start-20261213/standalone.json)
separates 48,592,360 exactly compared root bytes from 58,520 permitted private
scratch bytes in seven late PMM refusals. Preserved gaps and counters were
independently replayed. The 120,000 guard-byte checks belong to the original
execution harness; the payload trace does not retain those guard bytes.
Default-runtime adoption, the new exact-image stack proof and guest execution
are recorded in the current checkpoint above.
See the [contract](native-disk-init-memory-start.md) for refusal ordering.

## Retained standalone memory admission

`native_disk_init_memory_admit` now has fresh component qualification after
reconstruction: 61 real-provider coordinator calls and 130 controlled-provider
calls, with 51 additional direct original-provider comparisons. All 191 caller
observations, complete guarded roots and source identities were retained and
read back. The caller contributes 3,650 native text bytes; its five-object,
nine-ABI-record graph preserves all four original provider objects.

The [contract](native-disk-init-memory-admit.md) specifies exact low/startup
shapes, the existing 184,240-byte startup aggregate, request copying before
provider admission, u64 counter wrap and complete status forwarding. The
[summary](../validation/memory-admit-component/result-summary.json) keeps real,
controlled and direct-provider calls separate. The retained 81-object
runtime checkpoint above qualifies default-boot adoption while preserving
the memory-start and ENOTTY providers. Earlier host work lost during reset
remains UNKNOWN and contributes no pass credit. No whole-system gate is
promoted.

## Previous native ELF preparation

The boot assembly now delegates metadata-load/layout sequencing, phase and
counter publication, failure mapping and admitted-entry publication to
`native_disk_init_exec_prepare`. Its three roots reuse the original image,
512-byte runtime context and 152-byte adjacent startup/scratch aggregate.
The later user-context provider retains its exact 88-byte startup prefix;
no underlying storage is relocated. The ordinary gate retains capacity 24
and admits three objects, five ABI records and two external relocations.

The [completed checkpoint](../validation/native-disk-init-exec-prepare-20261213/README.md)
passes **208 native coordinator calls and 20 actual PC/Q35 boots with 520
completed returns**. The host cases distinguish 118 calls using real providers
from 90 controlled-provider cases. The guests include real load/layout refusals
and the eight-boot FIONREAD regression. All 78 predecessor objects remain
byte-identical; one new object produces a 79-object image. The exact-image
static stack proof and its margin rule are unchanged. All 359 declared
functional source inputs were re-read after the campaigns.

The first independent readback process ended with signal 9 and earns zero
guest credit. A separate process passed the unchanged verifier before boot
qualification. The source and numeric/hash summaries are published; complete
raw observations remain locally preserved. The
[contract](native-disk-init-exec-prepare.md) records the bounded one-BSP scope;
general execve, scheduling, SMP and remaining assembly are still open.

## Previous owned-page FIONREAD transport

The default HIA frame caller now supports regular-file FIONREAD output to
owned initial and anonymous pages. It stages the four-byte result with the
unchanged native owner, restores the full original request, requires complete
output admission and only then invokes the physical-copy terminal. Incomplete
plans return EFAULT without publishing a partial integer. Descriptor and owner
errors retain their ordering ahead of user-pointer admission.

The [completed campaign](../validation/owned-fionread-runtime-summary/README.md)
passes **3,317 native caller cases, 56 actual PC/Q35 boots and 1,692 completed
syscall returns** on one exact 78-object image. The focused cases contribute
279 native calls and eight boots with 212 returns; the other entries are
retained regressions rerun on this image. All 77 other complete objects remain
unchanged, totaling 2,167,480 bytes. The ordinary usercopy graph has 20 objects,
with nine shared providers, 18 imports and 34 external call sites. Static
boot-stack analysis retains a 20,032-byte maximum and a 64,192-byte requirement
inside the 65,536-byte reservation; these are not measured runtime high-water
marks. [The contract](native-disk-init-owned-fionread.md) records remaining
single-BSP, mapping and unknown-command errno limitations.

Separately, seven formerly outstanding entry points on the preceding init-file
image now pass 28 fresh boots and 936 returns. Their
[summary](../validation/exec-fetch-retained-summary/README.md) binds all 388
source inputs to the original commit and identifies each report. Recovery and
portable replay add no execution credit. Complete originals remain locally
preserved; the public summaries contain counts and hashes only.

## Previous HIA init-file acquisition

The default boot now calls `native_disk_init_exec_fetch` for `/bin/init`
acquisition. Ordinary HIA constructs both parser requests, checks the complete
48-byte stat result, enforces the unsigned 65,536-byte size limit and compares
the full read result with the stat size. It publishes phase, parser count and
file size at their original boundaries. Its 512-byte context retains the first
256 runtime-observation bytes and adds 256 private bytes. Failure diagnostics
remain 64 bits; an empty file still reaches the separate ELF short-image check.

The [acquisition contract](native-disk-init-exec-fetch.md) describes the new
two-object disjoint-view graph and its shared original parser. The final
composition contains 78 unique native objects. All 77 complete predecessor
objects, totaling 2,264,744 bytes, are byte-identical. The added object is
10,832 bytes with 9,308 bytes of text. Assembly boot text decreases by 124 bytes
and static requests by 82 bytes; the remaining bootstrap, transport and
observation assembly still prevents a claim of complete target-language purity.

The [canonical checkpoint](../validation/exec-fetch-runtime/README.md) records
**30 actual PC/Q35 boots and 554 complete syscall returns** on one frozen image:
twelve default cases with 308 returns, ten acquisition refusals with no user
calls, and eight retained positional-vector-v2 cases with 246 returns. Missing
init, a directory, an oversized file, an empty file and a corrupt first data
block are exercised on both boards. Complete private state, stat replies,
ELF buffers, disk snapshots and existing CPU/memory observations are checked.
The separate 319-call host campaign includes 22 real ext2 parser cases and 297
controlled-parser cases. Its recorded full-root comparisons total
1,359,052,288 bytes; this count does not add guest executions.

The current exact-image boot-stack proof keeps the 20,032-byte bound and the
64,192-byte requirement inside the 65,536-byte reservation. Forty-eight
negative controls and five positive controls pass. Kernel end remains
`0x4d2000`, leaving 1,101,824 bytes before the DMA guard.

The source inventory now includes 355 declared inputs. Six predecessor-binding
files, ten original IRQ qualification inputs and eleven read-stage inputs
omitted by the previous aggregate declaration are included before compilation.
All original compiler validators and fixtures remain unchanged. A root review
of 41 build reports finds all 347 recorded repository input identities in the
new declaration without missing or conflicting hashes. This is a check of
recorded identities, not instrumentation of arbitrary file reads or a proof of
compiler correctness. The actual build still reports `BUILT` with
`runtime_qualified: false`; its separate guest reports qualify the executed
workloads. General process replacement, scheduling and all full-Linux gates
remain pending.

The six closed local component archives retain 12,627 original members and
806,586,198 bytes. Their complete payload upload and final portable replay are
pending after an execution-service outage; the published checkpoint currently
contains execution and recovery metadata. Seven older runtime entry points
now assert exactly 78 objects without changing their remaining guards. These
seven entries are outside the kernel's 355 build inputs and have not yet been
rerun after their assertion edits. They add no execution credit above.

## Previous owned-page preadv2 and pwritev2

The default HIA frame now routes `preadv2` (327) and `pwritev2` (328) through
the complete owned-vector importer, physical-copy terminal and retained RWF
file owners. Exactly the full 64-bit R10 value `0xffffffffffffffff` selects
the shared cursor; other negative values fail before descriptor or vector
access. R8 is ignored for position construction and R9 flags use their low
32 bits. Full import and selected-position overflow checks precede flags,
while zero-total requests bypass flags. APPEND and NOAPPEND act per call
without changing persistent OFD flags. Explicit positions retain the shared
cursor, and current-position calls advance only their completed prefix.

The [v2 contract](native-disk-init-owned-piov2.md) retains the two-file,
4,096-byte resident policy and its generation and execution-pin constraints.
It specifies sparse first-byte-fault effects and the distinction between
accepted RAM-owner flags and general durable or asynchronous storage.
The outer context is 122,880 bytes; the original 81,920-byte VM prefix and
65,600-byte ownership prefix remain unchanged. The ordinary usercopy closure
contains nineteen objects, seventeen imported providers, thirty-one external
call sites and eight providers shared byte-for-byte with earlier compositions.
That checkpoint's image contains 77 objects: 76 complete objects and
2,156,648 bytes match the arena predecessor, while the complete frame-caller
object grows from 92,984 to 108,096 bytes. Its text section is 100,055 bytes.

The [canonical v2 checkpoint](../validation/owned-piov2-runtime/README.md)
passes six native host campaigns with 3,038 caller invocations, including
1,372 focused v2 cases with ordinary-memory planning/copy doubles. Its actual
PC/Q35 matrix passes **48 boots and 1,480 complete syscall returns** on one
frozen image. Eight new boots contain 112 v2 calls, thirty cursor observations,
ten F_GETFL observations and twelve complete 1,024-vector calls. Forty
retained boots cover positional and sequential vectors, scalar I/O, fstat,
pathname metadata and open. Complete added scratch comparisons cover 40,960
bytes per guest. These observations do not capture every intermediate kernel
state. The declared top-level manifest records 324 source inputs, all bound
and reread; it is not a complete transitive build-input inventory.

Independent reconstruction found six additional build-time binding
predecessors omitted from that top-level list. Five complete files already
appear in the native artifact snapshots. The descriptor-flags sidecar's full
bytes were absent, but a separately archived common-VFS build report already
recorded its complete-file SHA-256. The release preserves the original
reports unchanged and supplies explicit predecessor bytes from the fixed
published revision, matching that original hash and the derived source
bodies. The supplement records when those bytes were added and retains the
input-list omission receipt. The subsequent startup-coordinator build repairs
the aggregate declaration and also includes the original IRQ and read-stage
dependencies described above.

The independent [Linux reference](../validation/owned-iovec-v2-linux-reference/README.md)
passes 212 controls on host Linux 6.18.64 and 424 probes on the pinned Linux
7.3.4 PC/Q35 guests. Its complete table/payload comparisons cover 23,445,504
bytes, alongside file contents, sizes, cursors and flags. The explicit
Linux-only capacity counterexample remains outside HIA resident parity.
Reference execution supplies no HIA guest credit. The image ends at
`0x4d2000`, with 1,101,824 bytes before the DMA guard; its mandatory synchronous
boot-stack bound remains 20,032 bytes. Strict resource-literal restoration
now rejects extra or duplicate JSON keys and invalid suffix shapes. All
seventeen whole-Linux gates remain **HOLD**.

## Previous bounded disk-init resource layout

The default runtime selects `disk-init-arena-v1` before source derivation,
compilation and sealing. Shared builders retain `legacy-fixed-v1` by default.
Writable kernel roots begin at `0x400000`; the final image must end below
`0x5df000`. DMA occupies `[0x5e0000, 0x5e9000)` inside its separate guard,
and the 256-byte device context begins at `0x5f0000`. Legacy user pages,
temporary loader aliases, the ext2 snapshot and the physical allocator keep
their existing disjoint reservations. The resource contract makes no new NX
claim for kernel identity mappings.

The [arena contract](disk-init-arena.md) records eighteen derived HIA owners
and seventy exact full-line integer edits. Each edited source reverses to
its complete predecessor SHA-256 and Git object identity. The thirteen
preserved qualification, lock and legacy files remain byte-for-byte equal;
the original 48-input VM and 53-input user qualification validators still
pass. Separate arena terminal and fixture variants preserve the original
compiler profiles and privileged qualification gates. An independent finite
scan rechecks the constants and source/object identities of the actual
77-object composition; it is not a proof of every computed address.

The final [runtime checkpoint](../validation/disk-init-arena/README.md)
records **54 actual PC/Q35 executions and 1,844 complete syscall returns**
on one production image, including the two expected low-memory refusals.
Writable-media and read-only-media boots, physical-memory-size coverage,
anonymous allocation and release, protection, owned usercopy and owned
positional vectors all use that exact image. Four separate legacy/arena
entry-fixture boots pass 196 native calls. Native host tests and independent
receipt checks retain their own counts and do not add guest execution credit.

Direct predecessor comparison preserves 61 complete native objects
(1,831,696 bytes), changes sixteen objects without changing their lengths,
and preserves the owned-vector caller. The 58/64-object preservation claims
inside the staged builder compare stages under the same selected resource
profile; they do not assert that all those objects equal the old layout.
The final image ends at `0x4ce000`, leaving 1,118,208 bytes before the DMA
guard. Its synchronous boot-stack bound remains 20,032 bytes, with the fixed
64,192-byte margin requirement inside the 65,536-byte reservation. Actual
cache reuse and four mandatory-proof tamper controls pass without a new
revision or changed image. Build qualification remains separate from these
completed guest campaigns; all seventeen whole-Linux gates remain **HOLD**.

## Previous owned-page preadv and pwritev

The default HIA frame now routes `preadv` (295) and `pwritev` (296) through
the complete owned-vector importer and the retained native positional file
owners. The full original R10 value is checked before descriptor and table
access; the x86-64 R8 high argument is ignored. A positive imported total is
checked against the original explicit offset before the resident transfer
bound or append EOF selection. Both operations preserve the shared cursor,
including partial transfers and zero-prefix sparse writes. The private table
remains stable when a read destination aliases its original user array.

The outer context remains 106,496 bytes with the original 81,920-byte VM
prefix. All 15 imports and 77 native objects are retained. Only the frame
caller changes; the other 76 complete objects, totaling 2,156,648 bytes, are
byte-identical to the preceding owned-vector image. The three reused
positional imports increase caller call sites from 25 to 28. This image ends
at `0x3dc000`, leaving 143,360 bytes before the DMA reservation. Its mandatory
synchronous boot-stack proof retains the 20,032-byte bound, 64,192-byte margin
requirement and 65,536-byte reservation.

The [positional-vector checkpoint](../validation/owned-piov-runtime/README.md)
retains five native host campaigns totaling **1,666 caller invocations** and
eight actual guest campaigns totaling **40 PC/Q35 boots and 1,234 syscall
returns**, all using one frozen image. The new eight guest boots include 104
positional vector calls, 24 actual lseek cursor observations and eight
negative-offset controls. The host tests use real native scalar/positional
owners with planning/copy doubles; the guests execute the privileged copy
terminal. Each vector boot compares full user/anonymous pages and all 24,576
added scratch bytes, plus final canonical state and allocator publication.
Complete per-call kernel states are not observed. The immutable build report
remains `BUILT` with `runtime_qualified: false`; separate guest reports qualify
their executed workloads.

The independent [positional Linux reference](../validation/owned-positional-iovec-linux-reference/README.md)
passes 139 raw controls on host Linux 6.18.64 and the same controls on each of
the fixed Linux 7.3.4 PC/Q35 guests, giving 278 target probes. Complete
table/payload comparison covers 15,372,288 bytes across the three executions,
alongside complete file contents, sizes, cursors and return values. A
Linux-only capacity control extends a file beyond 4,096 bytes; this behavior
is explicitly outside the resident profile and is not counted as HIA parity.
General filesystems, arbitrary addresses, scheduling, SMP and all whole-Linux
obligations remain pending. See the [contract](native-disk-init-owned-piov.md).

## Previous owned-page readv and writev

The default 77-object image admits up to 1,024 vector descriptors for `readv`
and `writev`. It captures the complete table before any payload effects, with
the specified length/base access order and a separate full data-range pass.
Tables and payloads can mix legacy and owned pages. The existing six native
scalar providers retain descriptor admission, file state and one final prefix
commit. Read destinations may alias the original user table. Partial copies,
append, shared cursors and zero-prefix sparse writes retain the bounded Linux
reference behavior.

The outer context grows to 106,496 bytes, including a private 16,384-byte table
and a separate 4,096-byte payload. The original 81,920-byte VM prefix and
65,600-byte ownership prefix keep their layouts. Legacy delegation receives
only its original prefix. The other 76 complete native objects remain
byte-identical to the owned-open image. The exact boot-stack bound remains
20,032 bytes, requiring 64,192 bytes under the unchanged policy and admitted
by the 65,536-byte reservation. This image ends at `0x3db000`, leaving 147,456
bytes before the DMA reservation.

The [owned-vector checkpoint](../validation/owned-iovec-runtime/README.md)
retains a clean canonical build and all four host and seven guest campaigns.
The host campaigns total 1,279 actual native caller invocations; their
instrumented planning/copy imports retain their explicit limits. Eight vector
guest boots execute 224 syscall returns and 96 vector calls. Six other
campaigns contribute 24 boots and 786 returns. All **32 boots and 1,010 returns**
use the same frozen image. Full user pages, file state, allocator publication
and the complete added scratch region are observed; complete per-call kernel
states are not. The build remains `BUILT` with `runtime_qualified: false`.

The separate [fixed Linux reference](../validation/owned-iovec-linux-reference/README.md)
executes the same 57 authored raw-syscall controls on host Linux 6.18.64 and
each of the fixed Linux 7.3.4 PC/Q35 guests. The 114 target probes exclude
setup and observation syscalls and compare 6,303,744 complete table/payload
bytes across all three executions, plus file contents, size, cursor and
returns. It provides reference observations, not HIA runtime qualification.
General VFS, arbitrary userspace addresses, process creation, scheduling, SMP
and all whole-Linux obligations remain pending. See the
[vector contract](native-disk-init-owned-iovec.md).

## Previous owned-page open and openat input

The default 77-object image now captures bounded owned-page pathname inputs
for `open` and `openat`. The unchanged original native open providers retain
descriptor admission, flags, truncation, append, generation and cursor
publication. A separate 64-byte path capture accepts a terminating NUL in a
readable prefix, preserves the original pointer for incomplete captures and
restores every temporarily normalized private packet word. Descriptor
exhaustion keeps its existing precedence over an inaccessible pathname. The
provider's signed 32-bit result is explicitly extended to the syscall's
64-bit return value.

The ordinary usercopy graph has 17 objects, 27 ABI records and ten import
relocations. All six shared providers are byte-identical to the retained
runtime, including both open providers. Compared with the preceding pathname
image, 76 of 77 complete native objects are unchanged; only the HIA frame
caller changes. The exact-image boot-stack proof retains its 20,032-byte bound
and 64 KiB reservation. The image ends at `0x3cd000`, leaving 204,800 bytes
before the DMA reservation.

The [owned-open checkpoint](../validation/owned-open-runtime/README.md)
retains 270 native host calls, of which 254 enter the original open owners;
the host physical-copy imports remain doubles. The final image separately
passes four actual open guest boots with 112 syscall returns, including 50
owned-path open calls, and four pathname-metadata regression boots with 122
returns. All eight PC/Q35 boots bind the same image. Per-call user snapshots
and saved return registers are combined with complete final physical-page
and kernel-state comparisons; complete intermediate kernel states are not
observed. Source, compiler, executable and disk identities are frozen and
reread. The build report remains `BUILT` with `runtime_qualified: false`;
the separate guest reports qualify only their executed bounded workloads.
See the [open contract](native-disk-init-owned-open.md).

## Previous owned-page pathname metadata input and output

The default composition now links 77 native objects. Bounded `stat`, `lstat`
and `newfstatat` output uses the existing owned-page planner and physical
terminal. The unchanged packet and newfstatat owners preserve resident
pathname semantics; the complete legacy page is snapshotted before metadata
execution, and every temporarily normalized packet word is restored before
output planning. Metadata errors precede output copying. Complete 144-byte
output returns zero; an admitted partial or zero prefix returns `-EFAULT`.
Pathname input now also uses owned initial process pages and bounded anonymous
memory. A separate request and plan capture at most 64 bytes before metadata
publication; a terminating NUL in a short readable prefix is accepted without
requiring the following page. The retained parser reports `ENAMETOOLONG` for a
complete nonterminated capture. Incomplete prefixes preserve the original
pointer for the existing error-order policy. Both legacy and owned metadata
outputs retain their separate bounds and publication rules.

The ordinary closure passes the unchanged gate24 with 15 objects, 24 records
and nine relocations. Four shared providers are checked byte for byte against
the retained 64-object base. Every added text and declared external call is
bound in both executable encodings. The mandatory synchronous boot-stack
proof admits a 64 KiB reservation with a 20,032-byte bound. The pathname image
ends at `0x3cc000`, leaving 208,896 bytes before the unchanged DMA reservation.
All 76 other complete native objects match the preceding small-stack image.

The actual compiled caller passes 582 invocations and 1,227 instrumented
imports, comparing 50,154,432 complete-root bytes. A separate provider campaign
passes 77,171 actual native calls and checks 652,432,864 root bytes, including
18,645 comparisons with the separately rebuilt original path-stat owner.
These host campaigns do not execute the privileged transport. The added
pathname caller campaign passes 102 further native entries and checks 408
instrumented import calls and 8,789,952 complete-root bytes.

The [owned-pathname checkpoint](../validation/owned-path-runtime-20261212/README.md)
records 20 actual PC/Q35 boots and 674 syscall/return pairs on one frozen
77-object image. Four new pathname boots complete 122 calls; four retained
metadata-output boots complete 146 calls; sequential I/O, positional I/O and
fstat each retain four separate regression boots. Together they copy 63,800
I/O or metadata bytes and 3,510 pathname bytes. Guest evidence combines
per-call user snapshots/register returns with complete final physical-page
and kernel-state comparisons; intermediate complete kernel states are not
observed. The build report remains `BUILT` with `runtime_qualified: false`;
the actual guest reports establish their specific behavior separately.
The [earlier remote CI receipt](../validation/owned-memory-ci-d6badbd4/README.md)
belongs to the original 256 KiB stack image. See the
[current pathname contract](native-disk-init-owned-path.md) and the
[metadata output contract](native-disk-init-owned-stat.md).

## Previous owned-page positional I/O native checkpoint

The preceding composition links 76 native objects. Bounded `pread64` and
`pwrite64` use the existing ownership planner and physical-copy terminal, with
new ordinary positional staging and commit providers. The full original R10
offset and RDX count are admitted before copying. Publication revalidates the
original request, commits only the copied prefix, restores private request
fields and leaves shared OFD cursors unchanged. The original positional
executor is reused only after complete object-byte equality.

The ordinary closure passes unchanged gate24 with thirteen objects, twenty-two
ABI records and nine relocations. Three providers are shared with the retained
64-object base. Both final ELF encodings bind all twelve added objects and
twenty-two added external-call relocations. The image ends at `0x3f0000`, leaving
61,440 bytes before the fixed DMA reservation; the original reservation and
layout assertions remain enforced.

Native caller controls pass 297 calls and 555 instrumented imports, comparing
25,594,272 complete-root bytes. Independent ordinary staging/commit controls
pass 9,762 native calls and compare 129,334,438 complete-root bytes. A separate
Linux 6.18.64 x86-64 observer passes 23 raw positional calls and checks sparse
zero-prefix publication, partial copies, append behavior and cursor retention.
These are different campaigns with different scopes; host execution does not
qualify the privileged terminal or guest integration.

Four PC/Q35 disk workloads are prepared for 150 actual syscall returns,
including 82 positional calls and 26,408 planned copied bytes. Those are
planned guest counts, not completed observations. The 76-object runtime is
currently BUILT with `runtime_qualified: false`; guest qualification and the
new revision's CI result remain pending. See [the positional contract](native-disk-init-owned-pio.md).

General pathname traversal, fault recovery, process creation, scheduling, SMP
and all seventeen whole-Linux gates remain open.

## Previous owned-buffer I/O and fstat checkpoint

That earlier composition contains 73 native objects. It retains the prior
64 objects and adds seven ordinary providers, a privileged physical-copy
terminal and a composed I/O and fstat frame owner. The added ordinary closure
passes the unchanged gate24 with nine objects, fifteen records and six
relocations; two shared providers are reused only after complete object-byte
equality. The final-image verifier binds all 190,373 added native text bytes
and sixteen added external-call relocations in both executable encodings.
The image ends at `0x3e6000`, leaving 102,400 bytes before the DMA reservation.
Relative to the earlier 72-object read/write image, 71 complete object byte
identities and all ten compiler identities remain unchanged; only the caller
changes and the existing fstat metadata provider is added.

The [owned-buffer frame](native-disk-init-usercopy-frame.md) admits sequential
`read`/`write` buffers in the original process pages and bounded anonymous
window. It plans an owned prefix, checks every selected mapping before any
data store, transfers at most 4 KiB across up to two physical frames, then
calls the unchanged VFS commit provider. Fstat obtains metadata before pointer
planning and copies its 144-byte record through the same owned-page transport.
Full output returns zero; an admitted partial or zero output returns `-EFAULT`.
It preserves the original saved registers, private RSI, ignored RDX, copied-count
suffix and canonical VFS/descriptor/OFD state. It never calls VFS commit.
The prior resident window and other syscalls delegate to the original VM/frame
owner. Its `.hia.vabi` contract 3 remains distinct from `.hia.uabi` contract 4.

The extended host caller controls pass 194 native invocations and 320
instrumented imports, comparing 16,718,144 complete root bytes and 74,496
canary bytes. They use nonprivileged doubles and do not qualify real transport
or VFS execution. The standalone ordinary Linux observer separately passes
37 raw fstat calls on its recorded Linux 6.18.64 x86-64 host; it compares
606,208 complete before/after bytes and rejects 189 corrupted observations.
That is a host reference, not a boot of the pinned Linux source.

The current [fstat checkpoint](../validation/owned-fstat-runtime-20261212/README.md)
passes eighteen boots on this exact image: four focused fstat boots, four owned
read/write boots, six legacy process boots and four actual permission-fault
boots. They complete 414 syscalls and 408 returns; six exits do not return.
Owned paths copy 29,414 bytes. Four expected CPL3 faults enter the native stop
path; no supervisor usercopy fault occurs. No remote CI pass is claimed.

The earlier 72-object [read/write checkpoint](../validation/owned-usercopy-runtime-20261212/README.md)
retains four new PC/Q35 boots with 116 syscall returns and 26,090 copied bytes,
plus fifteen legacy boots with 488 syscalls and six expected process exits.
Those nineteen boots and 604 calls qualify that exact earlier image; they are
not recounted as executions of the 73-object extension.

Positional I/O and pathname buffers retain their earlier limits. General fault
recovery, process creation, scheduling, SMP and every whole-Linux acceptance
gate remain open. The older checkpoint sections below retain the scope and
object counts of their original images.

## Native stop reporting in the default runtime

The default stop path now calls `src/disk_init_stop_report.hepta` for its fixed
message, full-width hexadecimal conversion and debug-port output. Assembly
retains argument and exception transport and the terminal halt. The current
composition has 50 native objects: 32 ordinary, eight boot and ten separately
bound privileged objects, with 20 external native calls. Both ordinary prelink
capacities remain unchanged.

The [50-object checkpoint](../validation/native-disk-init-stop-report-20261212/README.md)
passes 38 runtime boots: twelve writable-media, twelve read-only-media, six
process, four CR3 refusal and four actual CPL3 exception cases. It executes
766 syscalls with 760 returns; every failure observes the native reporting
record and exact debug line. The exception cases compare the original
registers and complete IST frame independently of the diagnostic record,
including exact RSP and callee-saved register restoration. Eighteen standalone
reporter boots additionally exercise full-width values and IF refusal.
An initial build rejected an outdated object-count assertion; its failed
attempt is retained separately from the passing image. The earlier PIC and
CR3 evidence remains tied to its original images; general fault recovery and
all whole-Linux obligations remain open.

## Native PIC masking in the default runtime

The default boot calls the HIA PIC mask owner after successful CR3 reload
and before initializing device context. It verifies IF is clear, masks both
8259 controllers, reads back their IMRs and returns a full-width status.
The two inline assembly port writes are removed. The retained
[PIC checkpoint](../validation/native-disk-init-pic-mask-20261212/README.md)
contained 49 native objects: 32 ordinary, eight boot and nine privileged
objects, with 19 external native calls. The [PIC contract](x86-pic-mask-all.md) records
standalone device checks; default guest observers separately retain the raw
QMP/HMP PIC snapshot and require both actual IMRs to equal 255.

## Native CR3 reload in the default runtime

The late default-boot CR3 refresh now uses the unchanged HIA root owner,
with exact same-root arguments and a full-width status guard before device
writes. The CR3 checkpoint had 48 native objects: 32 ordinary, eight
boot and eight separately bound privileged objects, with eighteen external
assembly call sites. Both native prelink capacities remain unchanged.
See the [contract and qualification](native-disk-init-cr3-reload.md). General
VM, SMP shootdown and every whole-Linux obligation remain open.

## Native initial user context and descriptor activation

The current default runtime moves GS callback-descriptor and initial-frame
publication into [native HIA](native-disk-init-user-context.md). The owner
accepts a readonly 64-byte physical request, the original adjacent 88 bytes
of ELF metadata and stack records, and a separate zeroed 176-byte context.
It validates every root and the fixed-layout relationships before writing
the sixteen-byte GS descriptor and full 160-byte user frame. Ordinary
refusals preserve all roots; pointer provenance remains a caller and build
obligation distinct from numerical bounds checks.

Default IDTR/TR activation now calls the unchanged HIA bodies in
`src/x86_idt_activate.hepta` and `src/x86_tss_activate.hepta`; see the
[activation contract](native-disk-init-activation.md). Inline assembly
GS/frame publication and `LIDT`/`LTR` were removed at this checkpoint. That
47-object composition comprised 32 ordinary, eight boot and seven standalone
privileged objects, with seventeen external assembly call sites. The ordinary and boot
graphs retain their existing gate32/gate24 limits. Early mode transitions,
the supervisor identity map, immediate CR3 reload, trap transport and callback
coordination still contained assembly at this checkpoint.

The actual eight-object boot graph passes 1,031 user-context native calls,
five protected-memory calls and two detected incorrect compiled controls.
The image
`4ea3eac6e2ee920a8a78c08978fb5be941c6ca993d1659fbdd619fdc52da8101`
passes thirty new PC/Q35 boots: twelve runtime, twelve read-only-media and
six process boots, with 766 actual syscalls and 760 completed returns.
Every boot observes actual IDTR/GDTR/TR and both native activation records.
Fourteen boots publish the exact native user context; sixteen stop before
that boundary and preserve its zero state. Complete startup/context roots
and all previous descriptor/page/ELF observations are retained. Cache reuse
preserves both images and the selected report exactly.

The first three boot attempts exposed a CRLF handling defect in the external
CPU observer. They remain failed attempts in the evidence. The corrected
observer retains raw QMP snapshot bytes before parsing, accepts the actual
wire line endings and rejects missing, duplicate or malformed descriptor
records. A cheap permanent regression is included in CI. The historical
44-object results below remain bound to their original checkpoint.
The [complete new evidence](../validation/native-disk-init-activation-context-20261211/README.md)
separates all failed attempts, successful runs and independent archival replay.
General process, VM, filesystem, SMP and whole-Linux completion stay open.

## December 11 native descriptor construction and ELF page coordination

The default disk-init image now replaces two more assembly policy regions
with native HIA. `disk_init_descriptor_tables.hepta` validates the readonly
physical request, all 256 trap targets and every initial IDT/TSS/GDT byte
before constructing the late tables. `disk_init_elf_pages.hepta` owns the
five selectors, complete planning pass, envelope staging and page filling.
Its original public plan body and unchanged fill provider remain bound.

The ordinary graph keeps 32 objects and has 70 ABI records and 46 external
relocations. The boot graph has seven objects, ten records and three external
relocations. Both use their unchanged gate32/gate24 limits. Five privileged
terminals bind separately, giving 44 actual linked objects and fourteen
external assembly call sites. Both final ELF encodings bind the exact
arguments, refusal checks, descriptor request and LIDT/LTR activation bytes.

The actual integrated graphs pass 5,409 descriptor calls, nine protected-root
calls and three detected incorrect-publisher controls; 831 ELF-coordinator
calls, four protected-root calls, eighteen preserved public-plan calls and
five controlled fill-refusal positions; and the existing 3,422-call paging
campaign. The runtime image
`7a2275a81d89aa3634ec1eb3384f4a87f86067b84242f9243fcc4625fb166ecd`
passes twelve writable-media boots, twelve read-only-media boots and six
process boots. These include 766 syscalls, 760 returns, 54 fstat requests and
all prior file/ELF/memory refusal boundaries. Every boot compares complete
descriptor state and the ELF coordinator state. Repeated cache publication
preserves the exact selected revision and both executable images.

The [retained evidence](../validation/native-disk-init-boot-owners-20261211/README.md)
binds this checkpoint separately from the earlier paging-only image. These
are exclusive one-BSP boot publications. General process/VM/filesystem
support, atomic live descriptor updates, SMP and all whole-Linux gates remain
open. At that checkpoint, early mode switching, LIDT/LTR activation, trap
transport and callback coordination still contained assembly.

## December 11 HIA publication of the default init address space

The [native paging owner](native-disk-init-user-paging.md) now replaces the
assembly policy that installed fixed code, data, stack and copy mappings.
HIA validates all 3,072 bootstrap entries before publishing twelve entries
and a 32-byte receipt. Refusals preserve the complete native roots. The boot
graph contains six objects, nine ABI records and three external relocations
inside the unchanged gate24; the complete runtime binds 43 objects and
fourteen external assembly call sites. The actual readonly request, six
argument registers, status guard and immediate CR3 reload are checked in
both final executable images.

The owner passes 3,422 native calls from that actual boot graph, comparing
84,427,584 complete root bytes. Separate observer controls accept two legal
hardware-bit states and reject 113 mutations. Twelve runtime and six process
boots pass on PC/Q35. Sixteen admitted boots execute one paging call and
publish the exact receipt and eight user-page mappings; both actual memory
refusals preserve zero user tables and receipt. Every boot compares the exact
active CR3 and all table entries, permitting only accessed bits on present
nonleaves and accessed/dirty bits on present leaves. The 497-call frame host
regression and unchanged-build cache checks also pass.

The [complete evidence capsule](../validation/native-disk-init-user-paging-20261211/README.md)
retains the image, native objects, all host calls and guest observations.
Publication remains an exclusive boot operation: no actor uses affected
aliases until the bytewise writes and CR3 reload complete. General VM,
atomic live PTE replacement, SMP shootdown and all whole-Linux gates stay open.

## December 11 native fstat in the default disk runtime

The [resident fstat owner](native-vfs-fstat.md) now executes inside the default
native frame bridge. Its whole source body and unchanged graph/pin validation
predicates are bound into the existing object. The ordinary closed graph stays
at 32 objects, 68 ABI records and 41 external relocations; no prelink limit was
raised. The native function publishes the Linux x86-64 144-byte stat layout
from actual canonical inode sizes, with an explicit resident-filesystem policy
for identities, allocation and clock fields.

The standalone campaign passes 5,920 native calls, 130 actual host Linux ABI
observations and 39 guard/read-only-root checks. The actual runtime frame
campaign adds 200 metadata cases while retaining process, invalid-frame and
ordinary VFS coverage. Six PC/Q35 process boots execute 150 actual syscalls and
144 CPL3 returns, including 54 fstat calls; their disk programs retain 4,320
complete successful stat bytes for independent comparison. The twelve-boot
default-runtime regression also passes, including all file/ELF and memory
refusals and 308 returning syscalls.

No general filesystem metadata, timestamp clock, pathname stat/statx,
faultable copying, process ownership or whole-Linux obligation is qualified.

## December 11 standalone disk-init default

The default build now selects the [standalone disk-init runtime](disk-init-runtime.md).
The old Core allocator exercise remains available as `make foundation` and
its CI workflow names that target explicitly. The new image is built without
a disk or user test program, retains one native VFS context across callbacks,
and has no fixed call quota, completion interrupt or successful debug-exit.
An external QMP observer terminates its own emulator processes.

Native HIA now admits the actual loader handoff before touching device
resources. Its separate low-memory and post-image read-only roots cover the
real QEMU metadata placement without extending a read-only view across the
mutable kernel. Four independently linked HIA owners validate the raw map,
usable RAM and retained reservations. Their final host campaign passes 105
calls: 23 admissions, 59 refusals and 23 attempts to reuse a published receipt.

One unchanged runtime image passes ten actual boots. Four PC/Q35 positives
over 1/4 KiB ext2 complete 308 native syscall/bridge/CPL3 return pairs; four
file/ELF refusals preserve their distinct publication boundaries. Actual
8 MiB RAM and a 2 MiB loader module overlapping DMA refuse before device
initialization. Independent review reconstructs all final resident roots,
308 returned records, 30,720 page-table entries and the complete 163,840 bytes
of boot-memory work, including private scratch.

The build binds 42 native objects, 1,208,929 text bytes and 13 external assembly
CALL sites. Its unchanged gates admit separate closed graphs of 32 and four
objects; six privileged terminals bind separately. The revised build cache
verifies all current source, tool and artifact identities before reuse. An
actual bare `make` and a repeated cache invocation preserve the selected
revision and reproduce the exact formally executed ELF32 image.

The [complete capsule](../validation/native-disk-init-runtime-20261211/README.md)
keeps formal host/guest evidence, independent review, cache qualification and
separate development failures. Current scope remains one BSP, one fixed-layout
process, private resident copies and eager copying of a mapped 4 KiB window.
Assembly still coordinates ELF placement and AT_PHDR, early mode switching,
page tables and call marshalling. Linux exit, execve, faultable copying,
scheduling, general process ownership and all whole-Linux gates remain open.

## December 11 actual disk programs through native VFS syscalls

The [disk-program composition](native-ext2-vfs-disk-exec.md) now loads actual
ext2 `/bin/init` instructions into the existing native syscall/VFS chain. HIA
publishes admitted entry metadata, plans and fills the code/data pages, builds
the initial stack and enters the disk program. The boot contains no user
instructions. All three boot variants freeze before the eight independent
programs are generated; four actual executions produce distinct code/data/auxv
results independently reconstructed from disk bytes.

Four PC/Q35 positives over 1/4 KiB filesystems complete 88 syscall/bridge/CPL3
return pairs. Two missing-second-file cases preserve zero state before any ELF
call. Two bad-magic cases retain earlier successful imports but preserve the
metadata reply/scratch and never plan/fill pages, construct a stack or enter
user mode. These are different publication boundaries, without whole-boot
rollback. The new metadata owner separately passes 24 host calls, including
12 successful replies and 12 ELF/shape refusals with complete raw root/guard
and allocation-address evidence.

The complete graph binds 38 native objects and 1,130,290 text bytes. Its 32
ordinary objects fit the unchanged gate32 with 67 ABI records and 40 rel32;
six entry/device objects bind separately. All 12 external CALL sites, three
ELF64/ELF32 boot variants, 24,576 paging entries and 2915 artifacts are checked.
Final byte comparisons include 2,707,200 context, 294,912 executable-page,
524,608 executable-envelope, and 33,554,432 each of disk/snapshot data.
The [full capsule](../validation/native-ext2-vfs-disk-exec-20261211/README.md)
retains 185 distinct formal source identities, independent review and separate
failed/corrected development records.

AT_PHDR translation and fixed two-segment placement remain assembly. INT80
only observes completion. This checkpoint does not qualify execve, Linux exit,
dynamic linking, default boot at that checkpoint, mounted ext2, per-read disk
access, faultable copy or general process/SMP ownership. The then-default
allocator-test boot has a
4–8 MiB arena that overlaps the new device buffers; real handoff admission and
permanent resource reservations are required before these paths can become a
default running kernel. All full-Linux obligations remain pending.

## December 11 native HIA resident VFS coordination

The [resident bridge](native-ext2-vfs-bridge.md) now performs request creation,
eager user-page staging, common VFS dispatch and reply copying within one HIA
function. It uses the unchanged disjoint profile with exact saved128,
user4096 and context13536 roots. Context contains namespace96, packet224,
arena4192 and state9024 at explicit non-overlapping offsets. The full-u64
dispatch result survives the output-copy call. Raw frame adapters remain
outside the bridge; ordinary length refusals preserve every root byte.

A fresh host campaign passes 110 top-level native calls and compares 14,544
returned file bytes. Four new PC/Q35 positives execute 88 actual SYSCALLs,
88 bridge CALL/return pairs and 88 full CPL3 returns; two missing-second-file
boots refuse before user entry. Complete context comparisons cover 2,625,984
bytes, including 1,750,656 canonical-state bytes. User/neighbor comparisons
cover 1,130,496 bytes. Six snapshots retain 49,152 sector reads and 25,165,824
bytes each of original disks and native copies.

The actual boot contains 33 sealed native objects; the ordinary subgraph
passes gate32 with 27 objects, 62 ABI records and 40 rel32 calls. Seven actual
assembly CALL sites, full native text, both ELF load formats, all page tables
and physical roots are checked. The [capsule](../validation/native-ext2-vfs-bridge-20261211/README.md)
preserves the raw campaigns and independent reconstruction. The earlier
four-call composition and all four of its frozen source files remain unchanged.

The observation now covers the single bridge boundary. It does not assign
runtime counts to its four internal calls or claim intermediate staging
observations. Eager full-page copies, resident two-file storage, exclusive
BSP ownership and stable mappings remain explicit prerequisites. Mounted
ext2, demand I/O, fault recovery, persistence, scheduling, process ownership,
exec composition, default boot and full Linux acceptance remain open.

## December 11 initial disk-derived VFS through CPL3 syscalls

The [new composition](native-ext2-vfs-syscall.md) joins actual virtio/ext2
imports to existing native capture, packet/staging, common VFS dispatch and
return owners. Four PC/Q35 positives over 1/4 KiB filesystems pass 88 actual
SYSCALL entries and 88 full CPL3 returns. Two second-file ENOENT cases preserve
all 9,024 zero state bytes and execute no user entry. All 32 objects, declared
rel32 calls, actual call sites, both boot formats and physical ownership are
bound. Higher user virtual pages have distinct backing below active DMA.

The final campaign compares 1,750,656 canonical-state, 1,106,688 private-arena,
1,130,496 user/neighbor and 29,120 raw-frame bytes, alongside complete DMA,
six paging pages per boot and 25,165,824 bytes each of disk and snapshot.
Full-width 4,294,967,309 seek, shared-cursor pread, EOF, descriptor reuse and
full-u64 errno results are checked independently. Complete original and
development evidence is [retained](../validation/native-ext2-vfs-syscall-20261211/README.md).

The callback still uses assembly to carry views and sequence native calls;
all syscall routing and VFS decisions are HIA. Every call stages the complete
mapped user page, including zero-count/EOF cases. This is private resident
storage with stable mappings, not mounted ext2, faultable usercopy, general
process or exec semantics, persistence, scheduling, SMP or default boot.
No full Linux gate, source family or syscall obligation is completed.

## December 11 complete ext2 regular-file pointer trees

The [full-tree reader](ext2-indirect.md) supports all direct, single, double and
triple regular-file mappings. Only the mapper and range preflight changed;
17 other parser bodies remain identical. Every selected nonzero metadata/data
block receives existing range/allocation checks, zero subtrees produce zeros,
and complete preflight still precedes publication. The resident importer
contains the complete current parser body.

The final source-bound host campaigns pass 198 new full-tree calls plus 476
existing parser and 476 resident-VFS calls. The new device campaign passes six
PC/Q35 × 1/2/4 KiB boots and 396 parser calls, comparing 6,730,032 returned bytes.
Existing read, disk-ELF and resident-VFS cohorts pass another 18 boots. Across
the four guest cohorts, 196,608 native sector reads and 100,663,296 bytes each
of backing disks and native snapshots are checked. All seven raw campaigns
are retained in [the capsule](../validation/native-ext2-indirect-20261211/README.md).

The 4 KiB high-end sparse cases qualify raw format capacity, not Linux's
distinct 2,196,873,666,560-byte `s_maxbytes` policy. The one-MiB read, one-GiB
physical-image, direct/single-directory and two-4-KiB-inode VFS bounds remain.
The new higher-tier guest invokes the reader directly at CPL0; mounted
namespaces, syscall-time disk ownership, persistent writes, general process
semantics and default boot remain separate work. No full Linux obligation
changes to a completed state.

## December 11 initial native ext2 storage path

The [read-only ext2 parser](ext2-readonly.md) uses the unchanged borrowed-view
compiler and allocates no memory. It admits revision 0/1, 1/2/4 KiB blocks,
multiple inode groups, direct/single-indirect file mappings and sparse holes.
Complete mapping preflight precedes output writes. Its final 476-call host
campaign compares 378,272 file bytes and 2,256 metadata bytes across four real
filesystems, with seven protected-page probes. The large-file feature threshold
is checked at 2 GiB, including a zero high size word.

The [native sector snapshot owner](native-virtio-snapshot.md) moves initialization,
submission, polling and payload copying into HIA. The [actual disk composition](native-ext2-virtio.md)
passes six PC/Q35 guests across all three block sizes: 49,152 completed native
reads, 48 parser calls, and 25,165,824 bytes each of complete backing-disk and
resident-snapshot comparisons. Independent file contents are created after
the guest executable is frozen, and both native objects remain byte-identical
in the linked images. Boot and observation still use assembly.

Six additional device controls qualify nonzero source sectors, the maximum
8 MiB snapshot, and post-initialization capacity refusal. They complete 32,802
reads and preserve all 768 boundary-canary bytes. The refusal pair shows zero
submissions, completions and polls; the maximum-size pair crosses 16 queue
position wraps each. Timeout recovery remains unqualified.

This changes the `fs/ext2` source family from `NOT_IMPLEMENTED` to `IN_PROGRESS`.
It adds no complete Linux syscall or whole-system gate. Resident-image ownership,
VFS attachment, general executable loading, writeback/recovery and default-boot adoption
remain separate requirements. The [retained package](../validation/native-ext2-readonly-20261211/)
distinguishes all three runtime campaigns and the scalar admission checks.

The subsequent [disk ELF execution composition](native-ext2-exec.md) passes
four actual CPL3 executions and two exact native ELF-format refusals on PC/Q35.
Seven native objects perform disk snapshotting, ext2 reads, original ELF
validation/page planning/filling, initial-stack construction and IRET. Both
boot variants are frozen before six independent executable files are created.
All 26,112 file bytes, prepared/final user pages, hardware frames and 25,165,824
snapshot bytes match independent expectations. Native helper bodies remain
unchanged under the explicit borrowed-view export adapter. Assembly still owns
bounded placement, page-table/TSS setup and observation. The actual disk source
closes that bounded loader seam, while VFS execve, process replacement and
default-boot adoption remain open. [Complete execution evidence](../validation/native-ext2-exec-20261211/)
retains all 557 artifacts with the initial/final disk manifests distinguished.

The [native ext2-to-canonical importer](ext2-vfs-import.md) subsequently closes
the bounded disk-derived resident-VFS initialization seam. It requires an
entirely zero unpublished 9,024-byte destination and two distinct ext2 files,
each at most 4,096 bytes. Both complete data mappings pass before publication.
Four real host filesystem geometries pass 476 native calls: 184 importer and
292 unchanged descriptor-owner calls. Six PC/Q35 guests then pass 82 direct
native operations over actual virtio snapshots, including shared cursors,
EOF, close/reuse and an exact second-file refusal with zero publication.
Every pre/post request, user, reply and canonical byte is compared, with
physical interval, paging, native call and loaded-code checks. These private
resident copies retain the original RAM write semantics. General mount
routing, a per-read ext2 backend, persistence, new syscall/CPL3 composition,
process ownership and default boot remain open. Both original campaigns are
retained in [the VFS evidence capsule](../validation/native-ext2-vfs-20261211/).

## December 10 native user-copy integration

The separately locked [native supervisor copier](native-usercopy.md) executes
bounded transfer and precise CPL0 page-fault recovery in HIA-generated code.
Its final PC/Q35 campaign records 74 runs, 30 recovered hardware faults and
four subsequent resident-copy checks. The separate result/register observer
campaign contains eight runs. The contract retains a fixed two-page user
window, one BSP and explicit resident-buffer ownership.

The [first VFS composition](native-usercopy-vfs.md) connects actual copy
results to the existing admission/stage/commit providers. Its 52 runs record
38 copy calls, 38 commit calls and 22 recovered faults. The subsequent
[native HIA coordinator](native-vfs-usercopy-coordinator.md) moves admission,
checked stage-prefix borrowing, copying, prefix publication and commit from
assembly into HIA. Its separate 52-run campaign records 52 coordinator calls
and 22 recovered faults, comparing all 21,448 request/stage/state/user bytes
per run. These are successive compositions, not disjoint syscall coverage.

The coordinator uses a distinct privileged-view contract. Four native compiler
executables are identical, and six ordinary provider objects retain their
exact previous bytes. The ordinary gate still refuses privileged objects;
the sealed graph has a separate explicit observer. This does not establish
a general native privileged-object linker. The coordinator is a CPL0 callable
function with DF and IF clear; generic SYSCALL integration, process/SMP
ownership and whole-kernel acceptance remain separate obligations.

The next [positive CPL3 composition](native-vfs-usercopy-syscall.md) now
connects the unchanged coordinator to the separately qualified native capture,
frame-adaptation and return objects. Six cases on PC/Q35 execute 12 guests,
36 actual SYSCALL entries/returns, 24 coordinator calls and 12 full-u64
unsupported-call replies. Complete roots and captured/returned frames match;
there are no data-copy page faults in this campaign. Assembly retains a small
callback router, boot, stimulus and observation. This separate fixture leaves
the default kernel boot path unchanged; syscall-time fault recovery and
generic task ownership remain outside its scope.

The subsequent [native HIA full-u64 dispatcher](native-vfs-usercopy-dispatch-syscall.md)
removes read/write/unsupported-number selection from that assembly callback.
A separately locked combined source preserves the original coordinator and
compiler qualification. Eight mapped cases on PC/Q35 pass 16 guests and 48
observed native dispatch call/return pairs, including two high32 unsupported
selectors. There are 32 classified read/write requests, 16 unsupported results
and zero data-copy faults. The complete roots and frames remain checked;
internal leaf-entry counts are not independently measured. Assembly frame/view
marshaling and default-boot integration remain separate work. This raw full-u64
interface does not replace the separate Linux signed-low32 entry adapter.

The [coordinator workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48700492826)
passed every step at commit `2d5220a607f6582c22f05b5e0c32a69fb5e2cd66`.
The [reference lifetime repair](../validation/ci-reference-lifetime-20261210/)
separately preserves parent-owned shmem paths across child close_range and
exec. Its two ordinary host executions pass. The retained CI host numeric
profile discrepancy remains open. No complete Linux gate is closed.

The [actual CPL3 user-copy workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48704199678)
also passes at commit `dae5febd6ca7a9f92a7ceb190cf7fcb61f93b674`.
That head has 18 successful workflows and three remaining failures in older
host-reference comparisons. The separate [pinned shmem Linux reference](pinned-linux-shmem-reference.md)
now reproduces its kernel/configuration/lock exactly and passes one ordinary
file/exec workload on PC and Q35: two guests, twelve prefix calls and
twenty-six recorded workload results. Its collector receives operations and
input bytes without expected-result values. The retained-build CI validates
the build evidence and reruns this ordinary workload; it does not rebuild
Linux in CI. Existing legacy wrappers and assertions remain unchanged, and
this reference-only checkpoint does not resolve their remaining discrepancies
or add HIA target coverage.

The [dedicated shmem reference workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48707788004)
passes at `59a71657e7ddafd0b32c918d15939c234f957325`, including retained-build
validation and both actual ordinary guests. Its downloaded original artifact
is also hash-checked against all 52 retained runtime artifacts and six source
inputs. This CI result still supplies no legacy-campaign or HIA target credit.

The [fresh pinned-source and whole-target audit](../validation/full-target-inventory-audit-20261208/)
reconstructs the original Linux Git tree and retains complete before/after
acceptance outputs. Its canonical Kconfig repair restores 85 numeric-leading
declarations across 70 names. All 17 / 347 / 422 pending obligations remain;
the inventory repair is not behavioral implementation credit.

The separate [read-only native write admission](native-vfs-write-preflight.md)
export qualifies 1474 complete unchanged-input comparisons, including 699
comparisons with the retained native owner, plus 26 memory guards and ten
normally returning incorrect controls. It returns a full64 count or errno
without input-address access or owner publication. Its existing borrowed-view
compiler and sealed single-object build are qualified; this host component
does not establish copying, fault recovery, guest execution or Linux-wide
compatibility.

## December 8 sealed native VFS composition

The [native read-admission export](native-vfs-read-preflight.md) additionally
qualifies 1858 complete unchanged-input cases, including 1083 comparisons with
the retained owner, 960 actual Linux regular-file reads, 27 memory guards and
12 normally returning compiled controls. Its 17 helper bodies remain identical
to the existing sequential owner. No destination byte is accessed and no cursor
is published by this component; general copying and page-fault recovery remain
separate obligations. [Complete evidence](../validation/native-vfs-read-preflight-20261208/)
retains the native outputs and original observations.

The [native positional preflight](native-vfs-pio-preflight.md) adds read-only
admission for numbers 17 and 18 with 17 unchanged positional-owner helpers.
Its final campaign passes 3623 independent comparisons (1568 also
checked against the original Core owner), 648 actual Linux positional calls,
38 protected-memory calls and sixteen returning compiled controls. It checks
negative-offset, descriptor, numerical address and positive-overflow ordering
while leaving the shared cursor and all state unchanged. This is a host
admission component; copying, publication and full syscall closure are pending.

The [native staged-prefix write commit](native-vfs-write-commit.md) publishes
partial write results through the unchanged owner and restores the full original
request. Its final campaign passes 2898 independent cases, including 808
original-owner comparisons, 55 guards, 128 exact Linux memfd comparisons,
eleven returning wrong implementations and one eager-stage SIGSEGV control.
The original sparse-zero-fault mismatch is retained and corrected against
Git-tree-bound pinned shmem source: an initial fault can extend the hole while
preserving OFD cursor and generation. Actual user copying and its hardware
recovery are external to this host-qualified commit component.

The [native read stage and commit](native-vfs-read-stage.md) preserve the full
authoritative state while staging and publish only the copied-prefix cursor
advance at commit. Their four-object native composition passes 2055 stage and
6419 commit comparisons, 2304 actual Linux reads (64 partials and 120 initial
faults), 92 native memory guards and fourteen returning compiled controls.
All original request words are restored, and no inode changes on read. The
Linux reference supplies the faulted copy; a native destination-store recovery
path and its guest integration remain unqualified.

The native gate, ABI observer and linker now consume one immutable snapshot
of each compiler output. Recorded compile hashes are checked before the Linux
memfd inputs are sealed; the linker inherits those descriptors and complete
relocated/loaded text remains checked. The
[object-custody campaign](native-vfs-linked-io.md#immutable-objects-between-admission-and-linking)
retains its real-link controls and
[original evidence](../validation/native-object-binding-20261208/).
This establishes the byte identity of admitted and linked objects within the
recorded build, without extending compiler or memory-ownership claims.

The [common Linux snapshot](native-linux-vfs-entry.md) preserves all raw160
bytes and maps them into saved128 with signed-low32 syscall-number decoding.
Its guards include the final exit call. The separate
[common-entry/linked-I/O guest](native-linux-vfs-combo.md) and later unified
guests exercise that path before and after real file-backed exec. Retained
full-width provider interfaces are unchanged; the caller applies the Linux
number rule before invoking them.

The separately locked [checked-subview profile](native-hia-checked-subviews.md)
derives bounded read-only or mutable ranges while retaining the original
root/loan rules. Four native compiler generations match; older profiles still
refuse the new operations. Its compiler campaign has its own
[evidence](../validation/native-hia-checked-subviews-20261208/) and does not
itself claim guest execution. The unified router adopts that compiler to pass
exact provider views from three disjoint 224/4192/9024-byte roots. It ends
the loans before reading the complete u64 reply and preserves the state pin32.

| Host version | Native objects / ABI records / relocations | Directed / persistent / actual Linux calls | Evidence |
| --- | --- | --- | --- |
| Initial unified router | 7 / 13 / 6 | 772 / 242 / 242 | [First receipt](../validation/native-linux-vfs-dispatch-20261208/receipt.json) |
| Ftruncate and duplicate-from-minimum extension | 8 / 15 / 7 | 1380 / 248 / 248 | [Second receipt](../validation/native-linux-vfs-fd-extensions-20261208/receipt.json) |
| Dup2/dup3 replacement extension | 9 / 17 / 8 | 2138 / 261 / 261 | [Third receipt](../validation/native-linux-vfs-replacement-20261208/receipt.json) |
| Dense seek and shared status flags | 11 / 21 / 10 | 3686 / 268 / 268 | [Fourth receipt](../validation/native-linux-vfs-dense-flags-20261208/receipt.json) |

These are successive versions of shared coverage, not disjoint totals. The
third [host router](native-linux-vfs-replacement.md) also checks 1917 directed
cases with independent Python oracles, all eight live/closed Linux descriptors
with 4176 cursor/flag probes, 59 protected-memory cases, 20 normally returning
incorrect routers and five compile refusals. Every host receipt reports zero
guest executions. The [native replacement adapter](native-vfs-replace-syscalls.md)
has separate 7427-call directed and 399-call persistent/Linux qualification;
the router imports its unchanged saved128/reply96/state8992 body.

The preceding [eleven-object host](native-linux-vfs-dense-flags.md) routes dense
SEEK_DATA/SEEK_HOLE and shared-OFD F_GETFL/F_SETFL. It additionally models
3465 of its 3686 directed cases independently, preserves all three root
buffers and the executable pin, and detects 25 returning wrong routers.
Its mixed Linux trace has 4288 extra cursor/flag probes; 67 protected or
inaccessible-memory calls and five compile refusals remain distinct. The
standalone [dense provider](native-vfs-dense-seek-syscalls.md) and
[status provider](native-vfs-status-flags-syscalls.md) have their own evidence.

The current [twelve-object host](native-linux-vfs-dupfd-query.md) also routes
F_DUPFD_QUERY command 1027. Its retained host evidence covers 3993 directed
cases, 275 persistent/Linux calls and 29 returning wrong routers. The new
[actual-exec query guest](native-vfs-dupfd-query-guest.md) adds two positive
PC/Q35 runs with 146 raw captures, 132 unified routes and 28 post-exec queries.
The identical 3443-byte ELF passes on Linux. Two normally returning providers
that confuse inode and OFD identity are detected by that ELF's exact failure
path. The production guest composition has 14 objects, 26 ABI records and
11 relocations; every query preserves all state and user-page bytes.

| Actual PC/Q35 guest profile | Frozen composition and observations |
| --- | --- |
| [Original unified guest r6](native-vfs-unified-router.md) | Eight-object router plus packet/staging: 10 objects, 18 ABI records, 7 relocations. Eight runs; each normal guest has 73 captures, 72 selected returns, 66 routes, 132 staging calls and 264 immediate stage records. [Evidence](../validation/native-vfs-unified-router-20261208/) |
| [Unified replacement guest](native-vfs-unified-replace.md) | Nine-object router plus packet/staging: 11 objects, 20 ABI records, 8 relocations. Ten runs; each normal guest has 78 captures, 77 selected returns, 71 routes, 142 staging calls and 284 immediate stage records. [Evidence](../validation/native-vfs-unified-replace-20261208/) |
| [Dense-seek actual-exec guest](native-vfs-dense-seek-guest.md) | Eleven-object router plus packet/staging: 13 objects, 24 ABI records, 10 relocations. Four runs; normal PC/Q35 pair has 146 captures, 132 routes, 264 staging calls and 528 immediate stage records. [Evidence](../validation/native-vfs-dense-seek-guest-20261208/) |
| [Shared-status actual-exec guest](native-vfs-status-flags-guest.md) | Same 13 objects, 24 ABI records and 10 relocations. Ten runs; normal PC/Q35 pair has 154 captures, 140 routes, 280 staging calls and 560 immediate stage records. [Evidence](../validation/native-vfs-status-flags-guest-20261208/) |

The replacement guest's identical ELF executes on Linux and observes the
post-exec sequence dup3/GETFD/dup2/GETFD/close with full results 6/1/6/0/0.
Independent complete-state receipts cover final-target OFD release, shared
references and flag changes. Its omit-dup2 control returns full-width -38 and
reaches the exact user failure with the required state/reply differences.
The two earlier guest profiles retain the large result 4294967309, incorrect half-page
copy controls and a real CPL3 refusal of the private reply page. That page-fault
diagnostic establishes fixed mapping isolation, not faultable-copy recovery.

The dense-seek guest executes DATA/HOLE after actual file-backed exec, including
EOF refusals, zero-filled bytes below EOF and an independently opened cursor.
Its identical 3504-byte ELF exits successfully on Linux. A separately compiled
provider that returns the requested offset for HOLE is detected on both boards
by its exact complete-state/reply differences and the ELF's own failure path.
This guest retains the full64 seek and does not itself execute GETFL/SETFL.

The separate shared-status guest sets O_APPEND through a descriptor alias,
observes it through the original descriptor, appends despite a zero cursor,
clears it through the original and verifies the alias plus an independent OFD.
Its identical 3698-byte ELF and complete final file bytes agree with Linux.
Both boards detect a returning provider that skips only the flag store, as
well as full64 truncation and half-page copyout, and refuse actual CPL3 access
to the private reply tail. Those six returning detections and two fault
refusals are distinct from its two positive runs.

The unchanged replacement guest was also rerun against the current default
eleven-object router. Its [complete regression evidence](../validation/native-vfs-dense-flags-replace-regression-20261208/)
retains ten PC/Q35 executions: two positive, six returning-control detections
and two private-access refusals. The positive pair has 156 captures, 142
routes, 284 staging calls and 568 immediate records. Its identical 3727-byte
ELF exits zero on Linux. This checks compatibility of the new composition;
the existing test does not execute the two new command families itself.

The current router admits numbers `0,1,3,8,17,18,32,33,72,77,257,292` within
the retained eight-descriptor, two-inode, fixed 4096-byte user-window profile.
Fcntl commands are 0/1/2/3/4/1027/1030, with SETFL limited to represented O_APPEND;
dense-file seek origins are 0/1/2/3/4. All twelve corresponding syscall rows remain
`IN_PROGRESS`; no complete Linux obligation is closed by routing a number.
The host Linux comparator retains the explicit seek-origin and inode-capacity
limits: its mixed trace can create sparse files and uses 0/1/2 plus invalid 5.
The standalone dense provider supplies actual Linux DATA/HOLE comparisons on
materialized files; historical sparse-file discrepancies stay retained. The guests
use private kernel staging and already mapped user storage. General faultable
user copying, process/concurrent ownership, exec/exit integration beyond the
qualified paths, remaining assembly transport and broader syscall behavior
remain open.

The separate [direct native write entry](native-vfs-write-user.md) removes
whole-page staging for its bounded write composition, with 2057 independent
complete-state comparisons, 160 persistent calls, 288 Linux writes, 56 guarded
calls and eleven detected compiled controls. Its
[actual-exec PC/Q35 campaign](native-vfs-write-user-guest.md) retains six QEMU
runs: the production pair has 14 direct writes, including twelve early returns
with the actual input page absent. The same 3518-byte ELF passes on Linux.
Exact native eager-load faults and incorrect errno-extension returns are
detected separately. This establishes absence of unnecessary user access;
required-byte fault recovery and partial publication remain unimplemented.

### Default regression checkpoint

The [native object-inspection repair](../validation/native-object-inspection-20261209/)
reproduces a later default-suite failure byte for byte: `objcopy --dump-section`
without an explicit output rewrote its input ELF. All 32 affected Makefile
commands and both checksum-harness calls now preserve the input; the checksum
harness also checks complete object and shared-library identity after inspection.
The repaired default suite passes 172 direct test-script commands across 111
distinct scripts, plus one unittest command. Its 1439 inputs were frozen and
reread unchanged, and its exact executed Makefile is retained. Later optional
direct-write includes are outside that snapshot. The original failure and both
contaminated objects remain available; no reproduction assertion was weakened.

The default `make test` at public commit `5139a71` completed with exit 0,
running 170 test commands and 109 distinct Python test scripts. Its
[complete checkpoint archive](../validation/default-test-public-20261208/)
retains 2968 original files: 279949212 uncompressed bytes in an 1866556-byte
archive, SHA256
`416bfdc09c329b65df94451c218300f49020fb258220aca84b7efdc8f3ed0624`.
The earlier [62bce5 default-test receipt](../validation/default-test-20261208/)
remains unchanged.

The default graph includes closure-validator and inventory tests. It does not
execute the independent `full-acceptance` command or the separately named
object-snapshot, checked-subview, common-entry, unified-host, replacement-adapter
and unified-guest gates. Their own completed local receipts remain necessary.
Neither the default pass nor these component passes assert remote CI success
or alter the **17 / 422 / 347** pending full-target obligations and **HOLD**.

## December 7 continued native integration

The sequential-I/O v2 owner corrects the two reproduced numerical-address and
shared-cursor error-order gaps. Its host campaign checks 4,735 complete state
transitions, 36 protected-memory calls, 20 compiled controls, 432 existing Linux
comparisons and 108 error-order comparisons including all 76 historical inputs.
The new 30-run actual-exec campaign, the existing 12-run sequential campaign and
the regenerated positional owner's 18-run guest campaign pass. The original
audit failures remain retained. See [the v2 contract](native-vfs-exec-io-v2-syscalls.md).

The combined native openat/positional workload now has a Make target and a
required step in the positional-I/O workflow. Fresh integration executions
pass six PC/Q35 cases: two normal guests and four attributable compiled
controls. Complete shared-state handoff checks cover openat publications
consumed by pread64/pwrite64 before and after actual exec. See
[the combined contract](native-vfs-exec-open-pio-syscalls.md).
The six joint cases were rerun after adopting v2; new original evidence in
`validation/native-vfs-exec-open-pio-v2-20261208/` binds the changed positional
object. Earlier successful reports keep their original object identities.

The separate corrected-QEMU page-fault campaign was also rerun on this tree.
Its 50 executions retain 32 corrected-runtime passes, 16 detected compiled
defects and two unpatched architectural failures detected by the unchanged
error-13 oracle. The native HIA source and original emulator pin remain
unchanged. Complete new originals and source readbacks are in
`validation/native-integration-session-20261208/`. That checkpoint's full
acceptance remains HOLD with 17 gates, 422 syscall rows and 347 source-family
obligations pending. Remote CI outcomes are separate from these local runs.

## December 6 integrated checkpoint

The current published implementation through `deaab22` includes the following
qualified changes. Counts belong to their individual campaigns and must not be
added as disjoint whole-system coverage.

| Area | Actual implementation and validation | Retained evidence |
| --- | --- | --- |
| Open error ordering | `03fc82e`: native owner operation 13 defers captured pathname errors until FD/OFD capacity admission, matching pinned Linux 7.3.4. 5,088 native checks, eight compiled controls, 360 byte-identical operation-12 comparisons and 136 PC/Q35 native VFS-return runs passed. | `validation/open-name-order-20261206/` |
| IPv6 UDP | `3e20720`: native UDP6 and the composed six-protocol endpoint passed 92 PC/Q35 device runs. The main integration rechecked 73 source records (39 distinct paths) and reran the native UDP6 oracle and seven compiled controls. | `validation/native-udp6-20261206/` |
| Actual external IRQ0 | `deaab22`: real PIC/PIT delivery enters native RF-preserving capture, invokes the native IRQ0 dispatcher, acknowledges the controller and returns natively. Both the original and main-integration campaigns passed 36 PC/Q35 runs and seven compiler refusals; each campaign observed 74 real IRQs. These are repeated validations of the same scope. | `validation/native-kernel-rf-pit-20261206/` |
| File-backed exec and return | Already published before this checkpoint: actual file-backed exec, bounded repeated exec, old-image removal and qualified native full-register return have original evidence. Their different return profiles remain explicitly scoped. | `validation/native-guest-file-exec-20261205/`, `validation/native-guest-file-reexec-20261205/`, `validation/native-file-exec-user-return-20261205/` |
| Compiler recovery | The unchanged ordinary kernel-tlb compiler was reproduced from clean fixed Hepta source. All 2,491 original qualification files are retained for exact recovery. | `validation/kernel-toolchain-rebuild-20261206/` |

The open-order campaign issued all 89 raw Linux calls. On the actual Linux
6.18.64 host, 86 matched the pinned target and three full-table pathname errors
followed the older name-first order. The report stores those differences; they
are not matches. Native HIA always implements the pinned FD-first target.

The container source-receipt failure was corrected in `2a00a19` by trusting
only the exact checked-out workspace. The PIT workflow also includes that
necessary trust step. A queued GitHub workflow has no passing conclusion;
local execution evidence and remote CI status are reported separately.

The fresh closure report in `validation/main-status-20261206/` records **260
HIA sources and 37 non-HIA target source files under src/arch**. All **17
whole-system gates and all 422 syscall-table obligations remain
pending**. Sixteen x86-64 rows carry bounded IN_PROGRESS subsets; neither
those subsets nor a component PASS closes a full Linux gate.

The subsequent bounded argv/envp qualification is retained in
`validation/native-exec-vectors-20261206/`: 148 admission/layout cases, 513
captured-plan corruptions, stale/equivalent input controls, 26 byte-identical
legacy plans and the original 1,685-check exec suite passed. A complete
62-run PC/Q35 campaign covers the vector native-return path and current
legacy/non-exec regressions, with 726 prepared frames and successful Linux
execution of the identical ELF. A separate default-argument campaign is
retained as an additional regression, not a larger semantic scope.

The subsequent atomic-fragment qualification in
`validation/native-udp6-atomic-20261207/` handles one immediate IPv6 Fragment
header with zero offset and M=0, verifies the complete UDP request and emits
a normal UDP6 reply. It freezes 36 source/lock files, passes 24 final PC/Q35
runs and detects ten compiled mutants. Each positive device run consumes
129 inputs, returns 65 exact replies and proves 64 drop/recovery cases. The
Linux raw-socket probe remains BLOCKED by EPERM and receives no credit.
Non-atomic reassembly and general extension chains remain open.

Actual fixed-topology e1000 INTx is integrated from checkpoint `cf53cb1`.
Its original ten-run PC/Q35 campaign and a fresh main-integration Make campaign
each observe 912 real IRQs, 908 published returns, 604 positive RX frames and
304 exact replies, including 38 UDP6 atomic replies and 38 fragment refusal/
recovery pairs. Wrong-EOI and skipped-ICR controls reach exact native guards;
masked-IMS controls prove completed DMA, HLT and zero IRQ/publication before
an explicit diagnostic NMI. The complete raw files are retained separately in
`validation/native-e1000-irq-20261206/`. All 56 frozen inputs match the final
qualified checkpoint. The prior interrupted main attempt has no retained final
receipt and receives no passing credit. Shared IRQ, bursts, MSI/MSI-X, SMP,
guest sockets and physical devices remain open.

The post-INTx closure receipt records 262 HIA sources and 37 non-HIA target
source files, with all 17 full gates and 422 syscall-table obligations
still pending. The earlier 260-source receipt above remains historical.

The repeated-exec integration from checkpoint `0a9774f` adopts full native
integer-register return through the actual A/B/A sequence. Its original and
fresh main Make campaigns each pass 28 native PC/Q35 runs, 16 legacy runs and
1,510 independently reconstructed prepared frames. The same two ELFs execute
on actual Linux in the A/B/A sequence. The second/third return controls prove
exact stale-stack, unmapped-RIP and lost-R12 failures, including all 15 fault
GPRs. All 133 non-Makefile frozen inputs match the qualified source; the later
Makefile includes are separately exercised and all 134 fresh inputs are
frozen and reread. Complete original and repeated artifacts are retained in
`validation/native-file-reexec-user-return-20261206/`. This repeated fixture
uses one argument and empty env; repeated multi-vector execution, general
process ownership and Linux exec completeness remain open.

## December 7 native TCP6 owner

The independent TCP6 owner from checkpoint `e288745` is now integrated. Both
the original campaign and the fresh main Make campaign pass 4,722 native
calls, 84 protected-page calls, eight compiled host controls and 18 PC/Q35
actual-device runs. Each positive device run consumes 179 inputs, returns 152
exact frames and exposes 180 complete status/owner records. RX/TX indices
wrap 11/9 times. Every device run, including controls, ends normally with
exit 33; timeouts do not establish mutation detection. The unchanged public
six-protocol and atomic-UDP6 native campaigns also pass.

All 44 frozen inputs were reread. Only the workflow differs from the original
checkpoint, by adding exact workspace trust for its three checkouts. The top
level Make include was executed. Complete fresh originals and the independent
read-only contract review are in `validation/native-tcp6-owner-20261207/`.
The review credits zero extra executions and records nonoverlapping input,
output and owner views as a caller precondition, not a runtime alias check.

This is one passive connection and one outstanding segment with a bounded
512-byte queue. Automatic timers/retransmission, congestion control, active
open, concurrent connections, general receive reordering, guest sockets and
composition with the IRQ service remain open. The actual Linux socket route
remains BLOCKED by the recorded netlink EPERM; raw-frame peer validation does
not provide socket-ABI evidence. The fresh closure receipt records 263 HIA
source files and 38 non-HIA target source files, with all 17 full gates and
422 syscall-table obligations still pending.

## Seven-protocol native endpoint

The qualified combined entry from `aa02de5` and a fresh main Make campaign
each execute 24 actual PC/Q35 device cases and the complete native host
oracles. Each positive consumes 319 mixed inputs, emits 222 exact wire replies
and exposes 320 complete guarded owner/status records. All 50 project inputs
are frozen and reread. Eleven compiled controls include TCP misrouting,
stateless owner corruption and an incorrectly retained internal auxiliary
gate; every device control still consumes all inputs and exits normally.

The original TCP body is inherited verbatim. The six stateless bodies retain
their complete implementations with exactly six private empty-aux gates
adapted; public wrappers remain unchanged. Seventy stateless calls occur while
TCP has queued data, and all five connection phases preserve the complete
owner. Fresh originals, source review and binding are in
`validation/native-tcp6-endpoint-20261207/`. The source inventory now has 264
HIA and 38 non-HIA target source files. All 17 full gates and 422 complete
syscall obligations remain pending. This campaign uses polling; actual IRQ
composition, timers/retransmission and sockets are separately qualified work.

## Seven protocols and TCP through actual INTx

Checkpoint `1f69562` and a fresh main Make run each pass 12 PC/Q35 cases. Each
positive completes 249 RX inputs, returns 187 exact frames, records 436 actual
hardware IRQs/native publications and exposes 250 complete guarded owner
records. The observer separately records 16 consumed-zero and 46 refused
inputs, including stateless traffic across all five TCP phases and 28 calls
with queued TCP data. Native transport ownership must remain correct even
when controls intentionally corrupt TCP routing or owner state.

Six causal IRQ controls retain exact EOI/ICR refusal or independently observed
DMA/HLT/zero-IRQ/NMI behavior. Four protocol controls still consume all inputs
and exit normally. All 74 project inputs exactly match the checkpoint and
are reread with execution-tool identities. Complete original and repeated
artifacts are in `validation/native-tcp6-intx-20261207/`. This closes the
bounded IRQ/TCP composition gap while preserving exclusive, single-frame-in-
flight ownership. Concurrent RX/TX coalescing, bursts, shared IRQs, timers,
sockets and physical hardware remain open. Counts remain 264 HIA and 38
non-HIA target sources; all 17 full gates and 422 syscall-table rows are pending.

## Native raw SYSCALL capture profile

The independent profile from `0d5d647` and a fresh integration Make campaign
each pass 210 PC/Q35 runs: 18 valid inputs with 78 completed user syscalls,
174 exact refusals, 14 direct compiler-source controls and two positive plus
two negative instrumented DF probes. All 25 source/build inputs match and are
reread; every executing native text section is bound to its final image.
The final main Make recipe remains identical after the independent INTx include.

The raw export starts with SWAPGS and its first memory operation exchanges
RSP with the dedicated GS descriptor. It captures a complete 160-byte integer
frame before changing DF, validates the callback-selected frame, restores GPRs
and returns through SWAPGS/IRET. Actual user MOV GS, an unmapped unaligned
incoming stack, repeated calls and selected-frame returns are observed.
The native compiler was separately bootstrapped and qualified; main reuses
that exact retained compiler and freshly rebuilds all control/probe compilers.
The 36-guard lowering inventory is distinct from 22 dynamically observed guards.

`validation/native-syscall-capture-20261207/` preserves complete original and
fresh artifacts plus the independent VFS-agent source/evidence review, which
adds zero runs. The direct deleted-CLD control remains a retained failed
detection on QEMU; instrumented STD probes do not erase that limitation.
Descriptor/stack mappings, nonalias and selected-frame lifetime remain caller
preconditions. The existing VFS assembly entry is not replaced here; general
IRQ/NMI composition, page-fault capture, SMP and physical hardware remain open.
There are now 265 HIA and 38 non-HIA target source files; all 17 full gates
and 422 syscall-table obligations remain pending.

## Bounded native readv/writev

The `6cae234` checkpoint and a fresh main Make repeat each qualify native
syscalls 19/20 over the existing canonical RAM graph: 95 directed and 350
randomized cases, 82 actual Linux readv/writev comparisons, 16,555 plan/shape
checks, six protected processes and six compiled controls. PC/Q35 each execute
99 actual syscalls in their positive mixed sequence. Sixteen compiled/transport
control runs reach their exact CPL3 endpoints. Each 18-run campaign compares
320 full integer frames, complete 8992-byte canonical before/after pairs and
4096-byte user-page pairs. The 87-call host sequence also checks every live
cursor, mode, CLOEXEC bit and both complete inode contents after every call.

Both Make targets pass from an initially absent build directory after adding
the missing build prerequisite. All 105 original frozen inputs match and all
108 executed inputs are reread. Twelve recorded preprocessing comparisons
preserve the six old profiles against the actual main parent. Complete
original and repeated evidence is in `validation/vfs-iovec-20261207/`.

This remains one stable user window, two RAM inodes, eight descriptor/OFD slots
and 4096-byte file capacity. The existing assembly entry remains. General VFS,
mappings, allocator failures, concurrency and compat ABIs are open. The source
audit targets Linux 7.3.4; the executed host oracle is 6.18.64. There are 266 HIA
and 39 non-HIA target files, with 18 syscall rows recording partial progress.
All 17 full gates and all 422 syscall-table obligations remain pending.

## Complete tracked Linux source identities

The fixed upstream tree now has an executed, complete size-free path/mode/OID
manifest: 96,081 leaves and 6,285 tree positions including the pinned root.
Every directory object is reconstructed and the leaf set independently
re-enumerated. All 1,938 distinct selected Kconfig blobs are rehashed, producing
22,673 physical declaration candidates, including six explicit unparsed rows;
these are lexical candidates, not an evaluated Kconfig graph. Fourteen
adversarial host tests and the fresh main build/readback pass. All seven output
artifacts and the full report are byte-identical to the retained originals.

The scope inventory gate records partial progress. Source symlinks remain
opaque, syscall/UAPI lists are path candidates, and generated exports, ABI
layouts, evaluated configuration and resolved driver IDs remain open. Neither
completion flag changes. This host source audit adds zero kernel executions;
266 HIA/39 non-HIA target files and all 17/422 full obligations are unchanged.
Evidence is in `validation/linux-source-inventory-20261207/main-*`.

## Native PIT0 epochs beside e1000 INTx

A separate 26-function HIA module adds ten clock/source-routing functions while
preserving all sixteen original NIC bodies. Its original qualification and
fresh main Make campaign each pass fourteen actual PC/Q35 runs: two positives,
eight exact hardware controls and four normally completed reader controls.
Both fresh positives consume 249 RX frames, emit 187 exact replies, publish
436 NIC interrupts and compare 250 complete TCP owner records and 627 clock
samples without mismatch. PC observes 24 PIT interrupts and 454 completed
waits; Q35 observes 26 PIT interrupts and 455 waits. Every IRQ's complete
GPR/RSP/RFLAGS image matches the independent pre-STI observation; additional
interrupts returning to an existing wait are counted separately.

All 82 original inputs and all 83 executed inputs are unchanged. The original
and fresh full raw archives, exact controls and independent source review are
in `validation/native-net-pit-clock-20261207/`. The new receipt rehashes all
395 manifested files plus the manifest itself. Review adds zero executions.
The source compiles twice with empty PATH to the same 43,944-byte native ELF.

The clock supplies completed one-shot windows, with a conservative elapsed
lower bound of `max(0, delta-1)*58976` cycles. Expired OUT or pending IRR0
returns busy and cannot arm a timer. Automatic retransmission, an upper bound
on service delay, natural Linux RX/TX coalescing, sockets and physical devices
remain open. There are now 267 HIA and 39 non-HIA target source files; all
17 whole-system gates and 422 syscall-table obligations remain pending.

## Actual Linux TCP socket peer

The existing native polling owner now completes real Linux 7.3.4 socket traffic
on PC and Q35. The final original and fresh main Make campaigns each run two
independent VM pairs: Linux calls socket/connect/sendto/recvfrom/shutdown/close,
and HeptaKernel executes its unchanged native queue and TCP owner. Each pair
echoes 1,095 bytes in five rounds of 1, 7, 64, 511 and 512 bytes. The final EOF
probe requests 512 bytes and receives zero. Both VMs exit normally with 33.

Each fresh pair retains 19 original Linux Ethernet frames, 15 selected native
RX completions and 13 exact HIA replies. Every complete TCP owner record and
native descriptor completion/release is compared, including CLOSED after
release. The host forwards original bytes without injection or pacing. All
13 original source inputs and 44 main inputs, including 28 transitively imported
local Python modules, are frozen and reread. The original bzImage/config are
reused byte-for-byte from their published build archive; this is not a new
kernel build. The sparse present-source audit is explicitly three files,
separate from the original build's 23,766-file audit.

The separate original INTx PC failure remains: a new RX cause arrives after
the TX ICR read, leaving PCI asserted at the native deassert guard. Independent
raw-trace replay adds no execution and keeps aggregate FAIL. The old Q35 trace
matches wire/state but used a zero-length EOF request; that old probe receives
no real EOF credit. Natural coalescing, transport timers, HIA socket syscalls
and general concurrent networking remain open. Full gates stay HOLD with
267 HIA/39 non-HIA target files and all 17/422 complete obligations pending.
Evidence is in `validation/linux-tcp-peer-20261207/main-*`.

## Actual fixed-Linux readv/writev reference

The same fixed Linux 7.3.4 image now executes 82 original interoperable directed
cases and the 87-call mixed prefix on each of PC and Q35. Both final original
and independent main campaigns pass 169 complete records per board with normal
exit 33. Each record preserves the raw result, complete 4096-byte user page,
both full file slots and all eight descriptor cursor/mode/CLOEXEC observations.
Only raw inputs enter the guest; model expectations remain on the host.

The executed backend is explicitly initramfs/ramfs. memfd_create returns ENOSYS
and statfs identifies RAMFS, so no memfd/tmpfs equivalence is claimed. The
original thirteen directed finite-capacity exclusions and twelve mixed suffix
exclusions remain explicit. Six mutations of retained observation copies per
board detect checker corruption; they are not kernel mutation executions.
All fifteen original source inputs and the input/expectation artifacts remain
byte-identical. Six pinned Linux source objects and all twenty-one raw syscall
number bindings are checked. Full original/repeated artifacts are retained in
`validation/pinned-linux-iovec-20261207/`. No target source or whole-system
acceptance count changes: 267 HIA/39 non-HIA, with all 17/422 full obligations
still pending.

## Actual fixed-Linux open-order reference

A fresh unchanged Linux 7.3.4 build now confirms the native owner's pinned
capacity-before-name-error policy at runtime. Both PC and Q35 observe EMFILE
for seven full-table openat cases; after freeing descriptor 71 they observe
ENOENT/EFAULT/ENAMETOOLONG for the four pathname-error cases. Every failed
open preserves the original data and cursor. A final successful O_TRUNC
clears the file while preserving the old OFD cursor and creating a zero cursor.
The original and fresh main Make campaigns each run two guests with 12 open
observations apiece and require normal exit 33. They repeat the same scope.

`validation/pinned-linux-open-order-20261207/` retains the actual bzImage,
configuration, complete build/probe commands and raw guest evidence. The
source audit enumerates all 96,081 tree blobs and verifies all 22,010 present
files, then rereads that map and execution-input hashes after the run. This
upstream reference closes the prior missing actual-baseline comparison; the
three differences on host 6.18.64 remain correctly recorded as differences.
The reference C init and Linux kernel are not HeptaKernel target components,
and no full syscall or whole-system gate changes status.

## Historical December 5 execution checkpoint

At that earlier snapshot the implementation checkpoint was `bf164675`, following the native full
integer-register return in `0672e0e`. Published source and original test
reports now establish these bounded paths:

| Area | Published change and actual scope | Evidence |
| --- | --- | --- |
| User return compiler | `ec0457f` adds a separate locked native profile for a 160-byte full integer-register user frame, including RF-bearing fault frames | `validation/user-frame-integration-20261205.json` |
| Actual user return | `0672e0e` composes Core frame preparation and the native terminal for anonymous-memory SYSCALL and page-fault returns; selected observer code contains no IRET or SYSRET | `validation/guest-anon-native-return-20261205/` |
| Canonical files | `25cda91` adds existing-path O_TRUNC with Linux allocation ordering, zeroing and retained OFD cursors, on top of seek/ftruncate and dup2/dup3 reclamation | `validation/native-guest-open-otrunc-20261205/` |
| Memory protection | `665a1ed` covers initial/changed R, RW, NONE, RX and RWX permissions in the bounded anonymous mapping profile, with real execution and protection faults | `validation/guest-anon-execute-20261205/` |
| PCI discovery | `72107d1` traverses bounded firmware-configured PCI bridges and binds the unique discovered e1000 BAR to native initialization and queues | `validation/discovered-e1000-pci-20261205/` |
| Five-protocol endpoint | `bf164675` composes ARP, IPv4 UDP, IPv4 ICMP Echo, IPv6 ICMP Echo and NDP in one native endpoint with an eight-frame RX backlog and actual peer address learning | `validation/five-protocol-endpoint-20261205/` |

The full-return integration passed 62 native-return, 56 prior native-entry and
40 legacy-entry PC/Q35 cases. The new path observed 1,480 syscall transitions,
286 fault frames and 1,766 independently reconstructed prepared return frames.
Those totals include negative controls; they are not a count of successful
returns. The normal guest executes 73 syscalls and 17 exact faults. It is
compared with 69 Linux operations and 17 real host protection-fault probes.
The frame preparation unit additionally passed 1,368 model cases, 2,736 guarded
calls, three inaccessible-input preflights and seven compiled controls.

O_TRUNC qualification includes 4,962 native checks, 368 mixed Linux operations,
six real FD-exhaustion ordering checks and a guest with 89 matching Linux calls,
including 17 truncating opens. Both native-entry and legacy-entry campaigns
have 22 PC/Q35 runs. The admitted profile remains two RAM inodes, eight FDs,
eight OFDs and 4 KiB per file; it is not a general filesystem.

The five-protocol checkpoint passed 88 device executions: 22 fixed-PCI runs,
34 discovered mixed runs, eight IPv6 learning runs, 16 bounded-backlog runs
and eight IPv4 learning runs. Host units recorded 9,559 accepted and 16,973
refused cases, with 23 extra dispatch refusals and 103 guarded calls. A normal
mixed stream consumes 241 frames, returns 121 byte-exact replies and drops
120 invalid frames, wrapping RX 15 times and TX seven times. Every positive
backlog run actually observed eight completed descriptors. The IPv4 peer
constructs Echo from the actual ARP reply and sends immediately, without
waiting for a per-frame completion marker. These remain external-peer learning
and bounded polling results; no kernel neighbor-cache or IRQ claim is made.

`compatibility/coverage.json` now records bounded IN_PROGRESS subsets for
read, write, close, lseek, mmap, mprotect, munmap, pread64, pwrite64, dup, dup2,
fcntl, ftruncate, openat and dup3. Their complete baseline semantics remain
pending, and common-table entries do not imply x32 ABI qualification. The
fresh isolated closure check and exact inspected tree are recorded in
`validation/full-closure-five-protocol-return-20261205.json`; older closure
reports remain snapshots of their own candidates.

The three push workflows observed for `bf164675` were still queued, with no
conclusion. Their exact IDs and URLs are in
`validation/ci-five-protocol-20261205.json`. Earlier successful CI below
applies only to its stated historical candidate.

### Remaining integration blockers after December 6

Qualified native integer-register return is adopted by anonymous-memory,
canonical VFS and actual file-exec paths. The separate RF-aware profile now
captures and returns from actual PIC/PIT IRQ0 at CPL0. General adoption of the qualified native syscall entry, raw page-fault
capture, bootstrap, extended CPU state, general capture-stack ownership,
nested interrupts and concurrent lifecycle semantics remain open.

The file path still needs general pathname/credential handling, unbounded
process-owned state, dynamic linking, complete argument/environment semantics
and fallible loading across general address spaces. Its published bounded
file-exec, rollback-before-publication and old-code-removal evidence must not
be described as unpublished. The repeated-exec and full native-return
campaigns retain their stated, distinct boundaries.

The seven-protocol network path now has actual bounded legacy INTx service
with the persistent TCP6 owner. General concurrent RX/TX coalescing, bursts,
resource allocation, fragmentation/reassembly, kernel neighbor caching,
sockets, routing and complete transport semantics remain open. General memory ownership, process
and scheduler semantics, persistent storage, security, all baseline
architectures/drivers and upstream workloads remain in the full target.

## Integrated implementation

The advanced guest line from #391, raw descriptor duplication from #432,
descriptor flags from #430, cumulative networking from #426 and the
privileged scheduler/kernel profile line from #303 now share one tree. Their source histories are preserved. This resolves the integration gap
between the previously separate guest, FD and network implementation lines.

| Area | Executed implementation | Current evidence |
| --- | --- | --- |
| Memory and boot | Native HIA allocator, COW transitions, physical copy/zero, ELF materialization and page-table changes | Independent model/guard checks and actual PC/Q35 guests |
| Task switching and reads | Real PIT A/B/A CPL3/CR3 transitions; native descriptor routing, file-state update and pre/post publication checks | 11 inherited guest targets, 132 PC/Q35 observations |
| Guest FD lifetime | Native close/borrow/reissue and occupied descriptor replacement under exclusive ownership | 18 close and 6 alias QEMU cases, with Linux host oracles |
| Coordinated descriptor flags | New native `F_DUPFD`, `F_GETFD`, `F_SETFD`, `F_DUPFD_CLOEXEC`; destination row and flags initialized in one call | 43,669 model calls, 24 protected calls, 90 raw Linux comparisons and 9 compiled controls |
| Coordinated descriptor lifecycle | New native close, dup2 and dup3 publish descriptor and flag generations together; occupied replacement and same-fd semantics | 17,280 model calls, 6,144 persistent steps, 172 raw Linux comparisons, 18 protected calls and 10 compiled controls |
| Native CLOEXEC sweep | Full-table preflight closes flagged rows and emits exact OFD release records; late refusals preserve all state | 1,179 model calls, 610 idempotence checks, 20 protected calls; 8 actual Linux exec images verify 64 closes and 64 survivors |
| Guest fcntl composition | 34 actual CPL3 calls exercise native fcntl, shared-cursor reads and close/reuse; all preserved GPRs checked | PC/Q35 positive and six hostile images; complete text of 23 native objects bound to final images |
| Guest descriptor and ELF transition | Actual close/dup2/dup3, native user copy, CLOEXEC sweep and native ELF materialization lead from A into distinct ELF B | 36 CPL3 calls; 26 PC/Q35 runs including 12 controls; 35 Linux raw calls and a real exec; 29 native objects per image |
| Privileged native adoption | Separate reproducible kernel compiler; actual HIA typed PIC EOI in PIT, CPL3 and private-CR3 paths; cumulative native scheduler sources integrated | 202 primitive hardware cases, 32 native EOI guests and 24 legacy guests; separate RF emulator blocker retained |
| Network protocol components | 39 native HIA checksum, IPv4/IPv6, ICMPv6 and bounded TCP components | 38 suites; all 39 sources independently verified and native objects reproduced; 274 mutation controls |

## Native execution added on 2026-12-04

The integrated history was merged to main through #433. Subsequent increments
were published directly after their source-bound validation. The following
completed work extends the earlier integration table; counts belong to their
individual campaigns and should not be added as disjoint system coverage.

| Area | Executed behavior | Retained evidence |
| --- | --- | --- |
| Multi-arena physical allocation | One native bitmap owner across 1–32 disjoint arenas; real frame writes, release and reuse | 7,753 model calls, 314 guarded calls, four compiled controls; 10 PC/Q35 runs in `validation/pmm-multi-arena-*-20261204.json` |
| Firmware-driven initialization | Native two-pass E820 admission and reservation carving; no allocator publication on preflight failure | 2,861 model calls, 362 guarded calls, five mutants and allocator interoperation in `validation/pmm-multi-init-native-20261204.json` |
| Raw loader map to owned frames | HIA parses actual variable-length Multiboot records, then initializes the multi-arena allocator | 2,263 parser calls, 374 guards, four mutants; 18 PC/Q35 runs allocate 985 or 2,008 real frames, preserving seven reserved sentinels; `validation/multiboot-mmap-*-20261204.json` |
| PIC/PIT programming | Typed native port I/O replaces the configuration bridge in the qualified guest variants | 58 PC/Q35 observations, ten profile refusals and 32 original EOI regression cases; `validation/native-pic-pit-20261204/` |
| IDT and TSS activation | Actual LIDT and LTR after native admission; independent SIDT, STR and busy-descriptor checks | 74 IDT and 88 TSS campaign observations, with real omitted-instruction controls; `validation/native-idt-pic-pit-20261204/` and `validation/native-tss-idt-pic-pit-20261204/` |
| Live CR3 switching | Actual native CR3 writes between the two owned task roots, with IF/old-root/physical-width admission | 110 PC/Q35 observations and 24 profile refusals; `validation/native-cr3-switch-20261204/` |
| Sequential user I/O | Actual variable-length CPL3 read/write with staged user-copy and file-state publication | 43 calls, 25 native objects, 28 PC/Q35 cases, six compiled controls and 34 matching Linux calls; `validation/native-guest-io-20261204/` |
| Positional user I/O | Actual pread64/pwrite64 use R10 offsets while preserving shared file cursors | 40 calls, 28 native objects, 30 PC/Q35 cases, six compiled controls and 36 matching Linux calls; `validation/native-guest-pio-20261204/` |
| Device DMA and packet replies | Native e1000 MMIO/descriptor ownership plus native Ethernet echo; an external peer supplies packets after readiness | 4,559 byte-model calls and 24 device cases; both boards return 40 exact replies; `validation/net-e1000-native-20261204/` and `validation/net-e1000-dma-20261204/` |
| Fixed owned Ethernet/ICMPv6 device path | Native Ethernet admission and encapsulation compose the unchanged IPv6 echo body; independent native RX recycle and TX completion handle drops with divergent indices | 4,840 host calls, ten protected-page calls and 50 device scenarios; PC/Q35 each consume 81 fresh frames, return 41 exact replies and prove 40 drops with subsequent valid reply fences; `docs/net-ipv6-native.md` |

Task retirement now rejects duplicate TID ownership before publication. The
build recipes also refuse unresolved native symbols before publishing output
objects. Their exact regression receipts are
`validation/x86-task-lifecycle-identity-20261204.json` and
`validation/build-publication-20261204.json`.

The native per-CPU/lease/page-ownership line includes bounded actual two-CPU
campaigns. Those contracts are retained alongside the predominantly single-CPU
user/file/device fixtures; general SMP composition remains unfinished.

### Exact commit CI and whole-target state

At remote commit `4585af848764e674f536423f1d21197537e02224`, all **108 push
workflows and one dynamic check** completed successfully. This verifies the
main-branch trigger repair and that exact candidate, not subsequent commits.
Run IDs, URLs, events, attempts and conclusions are in
`validation/main-ci-4585af84-20261204.json`.

The subsequent e1000 tree is
`72b95c18d0dd3dd64ca3352faa1edf03b04d5c2b`, published as
`c9d8d6fa29e37f7fdf384e3fd53d8362d5544804`. An isolated Git archive of that
tree was checked without concurrent working-copy changes. It contains **233
HIA sources and 19 non-HIA target files under src/arch**. All **17 whole-system
gates and 422 syscall-table obligations remain pending**. The command exits
2/HOLD, recorded in `validation/full-closure-2e2ecf7-20261204.json`. Auxiliary
assembly fixtures also remain explicit non-HIA execution/observation bridges.

The original narrower-profile RF-frame discrepancy remains recorded as
historical evidence; the separate full user-frame profile and actual anonymous
page-fault caller above now qualify RF preservation. e1000 TIPG readback and physical wire timing are also unqualified because the tested
QEMU model omits that register; the native programming write remains present.

The original foundation replay used the source tree
`359e7edb10490cbd5c970803290ec56ece7315c4`, published as
`049c19c6240749a2c8f7f1c5c12b9909f3d01f7b`. It passed 10,331 allocator calls,
76 guarded calls and the final 123-case boot matrix, as well as the guest
campaigns above. Boot prerequisite campaigns ran as actual make dependencies.
The networking replay and compiler/artifact identities are recorded separately
in `validation/network-integration-20261203.json`. The new descriptor and
user-mode composition reports are in `validation/native-fd-table-ops-20261203.json`,
`validation/native-fd-exec-close-20261203.json` and
`validation/guest-fcntl-20261203.json`.

The network integration also fixes a test-artifact defect: GNU objcopy section
inspection could rewrite its input before its hash was reported. The checksum
test now uses a separate inspection output and verifies the original native
object/shared library remain unchanged. The native machine text is unchanged.

## Native raw SYSCALL in the canonical VFS path

The qualified raw SYSCALL profile now serves the six canonical open, positional
I/O, seek, truncate, descriptor-replacement and truncating-open configurations.
The actual LSTAR target is the native HIA export. New native HIA modules install
the bounded GS descriptor, adapt the complete captured integer frame and publish
the result before the original native SWAPGS/IRET return. The boot object has
no SWAPGS, IRETQ or SYSRETQ and excludes the legacy `gopen_entry` in this profile.
An explicitly non-HIA callback still coordinates the existing VFS owners and
independent observations; this is not general syscall dispatch or SMP closure.

The final Make campaign passes 130 actual PC/Q35 executions: 124 existing
profile/control runs and six new composition-control runs. The existing cases
produce 2,582 captured frames and 2,580 returns; the two expected overflow
controls stop before return. The new composition controls add four captures
and four returns. The separate native frame oracle passes 759 cases, 1,518
guard-page calls and five compiled controls. Six legacy configurations retain
identical preprocessed sources with the new macro disabled. The original
older-host O_TRUNC ordering differences remain recorded, not credited as
matches. All 128 executed inputs are reread unchanged.

Complete source/object/image identities, every original guest record and trace,
the initial failed development campaign, and the final evidence manifest are
in `validation/native-vfs-syscall-capture-20261207/`. The Makefile and workflow
are separately bound after execution; a submitted remote workflow is not a
local execution receipt. Mixed IRQ/NMI composition, TLS/process replacement,
exec-context integration and physical hardware remain open. All 17 full gates
and 422 syscall-table obligations remain pending.

## Native TCP6 deadline and retransmission ownership

The separate read-only TCP6 owner composition now maintains a native HIA timer,
rebuilds exact SYN-ACK, remaining data/FIN and FIN-only frames, applies bounded
exponential backoff and restarts only after an admitted completion or ACK.
Completion carries the original submission generation and UNA/NXT interval.
HIA owns the nonwrapping generation; it advances on interval changes and each
prepared retransmission, including attempts for the same sequence interval.

The original candidate had a real stale-completion error: an old transmit
receipt could arm a new interval after ACK_SYNC. Independent native execution
found it, and the corrected interface refuses that exact interleaving. The
superseded source, binary and counterexample remain retained without passing
credit. The final native host campaign passes 15,114 calls, 1,081 complete
retransmission frames, 2,736 atomic refusals, six protected-page calls and eleven
compiled semantic controls. A separate review executes 41 timer and 13 original
TCP-owner calls, including nine atomic refusals, without the timer model.

The complete originals and source/object/text identities are in
`validation/native-tcp6-retransmit-20261207/`. This result qualifies preparation
and ownership of a retransmission under the stated clock and caller contracts.
It does not establish device submission, real lost-packet recovery, RTT
estimation, congestion control, multiple-flight operation or socket syscalls.
Actual device integration is still separate. All 17 full gates and 422 complete
syscall obligations remain pending.

## Phase-masked native INTx with actual bursts and Linux TCP

A separate HIA owner closes the original e1000 INTx failure observed when a
new RX cause arrived around TX acknowledgement. It enables only the current
phase's cause, disables both causes before reading ICR, accepts a combined cause
only with the required descriptor completion, and verifies controller deassert
before EOI. Worker entries require IMS0 before mutation. After releasing the
current RX, one next-descriptor observation restores any cleared notification
through native ICS; subsequent IRQ admission still independently verifies DD.

Both PC and Q35 pass an unpaced actual Linux 7.3.4 socket counterpart: four
successful VM exits, 15 RX/13 TX and 28 exact native IRQ records per board,
five binary echo lengths totaling 1,095 bytes, and a positive-length EOF read.
The existing pinned Linux image/configuration are reused and identified; the
HIA objects are freshly rebuilt twice and bound to the executed image. Host
relay code forwards original bytes without synthesized packets or pacing.

A separate sixteen-run directed burst/control campaign observes 262 actual
hardware IRQs. Both reply-burst runs consume 35 frames across the ring and
capture a real TX `ICR=0x81`; both drop-burst runs independently exercise
continuation. Quiet-gap runs prove empty descriptors and HLT before recovery.
Skipped ICR clear, missing ICS, wrong phase mask, a false RX cause without DD,
and worker admission with IMS enabled are each detected through exact native
guards or explicit live stalled-state evidence, never through a timeout.

The original failure, later observer-only development failures and all final
raw evidence remain retained. Final Linux and burst source/tool inputs are
reread unchanged. See `validation/native-coalesced-intx-20261207/` and
`docs/native-e1000-coalesced-irq.md`. This closes the demonstrated combined-cause
and bounded burst defect for the fixed exclusive BSP profile. Shared IRQ,
MSI/MSI-X, SMP, arbitrary ring pressure, physical hardware and Hepta socket
syscalls remain open. All full Linux gates remain HOLD.

The source tree at `8fa487d98af046108f1df56164eadfa3d9821f72` contains 272
HIA sources and 40 non-HIA target source files. A separate exact-tree closure
run excludes concurrent uncommitted work and retains all 17 full gates and
422 syscall-table rows as pending. The progress-only ledger refresh adds
the native VFS, timer and coalesced-INTx receipts without changing any gate or
syscall status. Its report is in
`validation/native-integration-checkpoint-20261207/`.

## Native scalar VFS syscall coordination

The new `x86_vfs_scalar_syscalls.hepta` moves lseek/F_GETFD argument decoding,
the closed owner invocation and complete signed/64-bit result selection into
HIA. The active assembly paths share one ABI transport call, omit their old
request construction and FD-generation lookup, and no longer link the standalone
flags export. Other syscall dispatch, memory copying and lifecycle coordination
remain explicitly non-HIA.

The entry accepts the captured 128-byte named-register view, a 96-byte reply
and the existing 8992-byte state. Exact source bindings retain the original
seek descriptor-to-publication code and flag validation helpers. The complete
module fits the existing compiler's limits without extending the compiler.
F_GETFD succeeds with all 8608 bytes after its descriptor prefix inaccessible;
no-op and refused state updates retain read-only-memory evidence.

The final main Make campaign passes 856 native cases, 29 protected-memory
calls, nine compiled host controls and 26 actual PC/Q35 guests. The twelve
positive guests contain 918 native raw captures/returns and 188 calls through
the new entry: 150 lseek and 38 F_GETFD. Fourteen guest controls detect argument,
generation, errno, result-width, setter and state-tail defects at precise
independent observations. The six original Linux host comparisons preserve
their recorded exclusions and O_TRUNC ordering differences.

Complete original native objects, images, traces and receipts are retained in
`validation/native-vfs-scalar-syscalls-20261207/`. Twelve macro-disabled
preprocessing comparisons against the recorded earlier source preserve both
traditional and native capture configurations. Open, dup/close, other fcntl
commands, data copying, exec coordination and general VFS semantics remain
separate work. All full gates and complete syscall obligations remain pending.

## Automatic TCP6 retransmission through real PIT time and DMA

The native timer now has a separately qualified actual-device composition.
Real PIT IRQ service supplies admitted epochs; HIA POLL alone decides expiry
and constructs the retransmission. The native split queue submits those bytes
and observes actual TX DD. The caller saves the HIA-issued generation and
original UNA/NXT before submission and presents that retained ticket to
TX_DONE. The assembly fixture transports this ABI and records observations;
it does not publish timer state or implement retransmission policy.

The complete Make campaign passes sixteen PC/Q35 cases. Four positive transport
runs recover a withheld SYN acknowledgment or a discarded 61-byte data/FIN
echo followed by a partial ACK and retransmission of the remaining 31 bytes
plus FIN. Six compiled-defect runs complete normally and expose premature
timing, an acknowledged prefix or a missing FIN. These ten runs retain 764
actual PIT IRQs, 38 real TX descriptor completions and 679 native timer calls.

Six separate actual-clock controls prove one late active window can rearm,
eight late active windows exhaust the finite attempt budget, and an expired
window with IRQ0 pending refuses immediately. The original minimum admitted
count is unchanged; retry never increments an epoch. A previous strict-arm
failure at the 85th IRQ is retained with only 84 published epochs and the
exact native guard. Its unobserved rejected count is not invented.

The archive under `validation/native-tcp6-retransmit-device-20261207/` retains
712 original files plus a manifest, both 93-input campaigns and an independent
raw-wire/clock/descriptor/ticket review that does not use the timer model.
The external raw peer actually receives originals and suppresses ACKs; this
does not claim a physical-link fault or a Linux socket loss experiment. NIC
completion remains polling, RX is serialized while waiting for TX DD, and
timer-plus-NIC-INTx service, concurrent delayed-DD/ACK hardware schedules and
Hepta socket syscalls remain open. Full Linux acceptance stays HOLD.

## Native dup and close in one owner call

The canonical raw-SYSCALL profile now decodes dup/close registers, admits the
complete graph, prepares a plan, publishes FD/OFD state and selects the result
inside one closed HIA call. The source retains 23 original owner functions and
the original sidecar/OFD publication block. Direct publication of three planned
FD fields replaces the externally staged descriptor transaction under the
explicit exclusive-owner, disjoint-view contract. Open still uses its original
transaction; no concurrent FD-table publication is claimed.

The active link omits the standalone dup, close and flags exports. One assembly
site transports the saved 128-byte frame, private 96-byte plan/result and
8992-byte canonical owner; it does not construct a normalized dup/close request
or select a backend. Eighteen macro-disabled preprocessing checks against the
recorded earlier tree preserve the existing configurations.

The final main Make campaign passes 11,640 full-state native differential calls,
29 protected-memory calls, eleven normally returning compiled host controls and
thirty actual PC/Q35 guests. Twelve positive guests execute 918 native raw
captures/returns and 158 lifecycle calls: 26 dup and 132 close. They also retain
188 calls through the unchanged scalar owner. Eighteen control guests detect
nine semantic defects, including a final inode-tail write after an otherwise
completed workload. Development checker mistakes remain retained without extra
qualification credit. The archive in
`validation/native-vfs-lifecycle-syscalls-20261207/` contains 1405 payloads and
its manifest; the host's 19 and guest's 118 inputs were reread unchanged.

## Linux socket recovery through native PIT-driven retransmission

Four actual Linux/HeptaKernel pairs now qualify controlled SYN and data/FIN
loss on both PC and Q35. The new native read-only TX selector classifies already
qualified endpoint/timer outputs, while the original TCP owner, retransmitter,
clock and split-DMA queue remain unchanged. NDP and pure ACK outputs complete
real DMA without falsely completing a TCP timer transaction. Every tracked
submission retains its original generation and UNA/NXT ticket before DMA.

All eight VMs exit successfully. Each Linux socket echoes 1095 binary bytes,
requests a positive-length EOF read and closes. The four pairs retain 624 actual
PIT IRQs, 60 real TX completions, six attributable automatic retransmissions and
eight explicitly discarded original frames. Each claimed recovery joins a
native POLL, a new generation, its retained ticket, real DD, the first forwarded
retry for that interval, and a Linux ACK that actually advances the native
owner. The selector separately passes 79 native cases, five compiled controls
and six calls using real memory protection.

The original first-final PC handshake completed but failed the causal gate:
an RX-driven SYN-ACK could explain its ACK before the timeout retry. That
entire failed attempt is retained. The final handshake loss rule instead drops
the fixed connection's nonzero-flow-label SYN-ACKs, bounded at eight; zero-label
Linux SYNs, identity changes and a ninth drop fail qualification. Forwarding
depends only on observed packet fields and counters, never on native timer
state or host-calculated deadlines. The final 351 original files and separate
development archive are retained in
`validation/native-tcp6-linux-retransmit-20261207/`.

This remains a controlled single-connection endpoint experiment. Linux starts
after the native ready observation; NIC completion is polled and RX remains
serialized during TX DD. The selector classifies trusted native output rather
than admitting arbitrary packet contents. General boot traffic, live delayed-DD
ACK races, timer-plus-NIC-INTx scheduling, congestion control, Hepta socket
syscalls and physical hardware remain open. All full Linux gates and complete
syscall obligations remain pending.

## Native F_SETFD with actual exec effects

The new closed F_SETFD entry selects syscall 72 and low-32-bit command 2,
decodes the low-32-bit descriptor and saved RDX argument, and invokes the
original descriptor-flags primitive with its original generation/sidecar
admission. Every other request delegates to the complete frozen scalar owner.
Only the addressed eight-byte flag word may change; inherited lseek/F_GETFD
behavior and unrelated state remain unchanged. The original 25 functions are
retained byte for byte and the setter has only the declared entry/op/argument
adaptations.

The final three-target Make execution passes 3940 full-state native calls,
24 native lifecycle steps, 28 protected-memory calls and nine normally returning
compiled host controls. A separate review executes 272 total calls, including
eight successful setters with the full 8608-byte unrelated tail inaccessible.
Raw Linux comparisons retain 64 setters, 128 getter observations, descriptor
reuse, failed exec and successful child exec.

Twelve actual PC/Q35 guests comprise four positive runs and eight compiled
controls. Positive runs contain 270 CPL3 calls, 146 native fcntl calls and
60 setters. The basic pair uses native raw capture for all 154 calls; the
file-exec pair retains its existing capture/return profile for 116 calls.
The identical Linux/Hepta ELF verifies descriptors closed by newly set CLOEXEC,
descriptors preserved by clearing it, independent duplicate flags and shared
cursors. Ten failed exec requests preserve all 9024 canonical/exec-pin bytes
and old mappings. An exec-publication mutant preserves the correct pre-exec
setter snapshots but fails at the new ELF's first descriptor observation.

`validation/native-vfs-fcntl-syscalls-20261207/` retains 846 payload files plus
their manifest, complete host/basic/exec reports, independent-review code and
the earlier pointer-inspector failure. The original live inputs were reread
for all 23 host, 119 basic and 134 exec entries. Main Make/CI integration adds
no VM or conformance credit. At that checkpoint native raw capture combined
with actual exec remained separate work; the subsequent bounded composition
is recorded below. General fcntl commands, process-owned tables, SMP and
persistent filesystems remain open. Full Linux acceptance remains HOLD.

The subsequent exact-tree progress checkpoint at
`86f252db44295ee4a8ebad3aee87e0f89fafed3b` contains 277 HIA sources and 40
non-HIA target source files. Its isolated Git-object materialization excludes
all parallel unpublished work. The updated ledger records the five scalar,
device, lifecycle, Linux-recovery and flags increments without promoting any
gate or syscall status. All 17 full gates, 422 syscall-table rows and full
source-family obligations remain pending. The unchanged closure regression
rejects twelve malformed manifests and holds a false completion declaration.
See `validation/native-integration-checkpoint-20261207-v2/`.

## Canonical native F_DUPFD and F_DUPFD_CLOEXEC

The new closed HIA owner admits full-width syscall 72, truncates the command,
descriptor and minimum argument to the existing Linux integer widths, and
implements commands 0 and 1030 against the complete canonical 8992-byte graph.
It retains the complete frozen scalar/flags and lifecycle helper bodies.
Other requests delegate to the flags/scalar owner; retaining lifecycle helpers
does not make this entry a new dup/close dispatcher.

After full graph validation, the owner selects the first free descriptor at
or above the requested minimum. One call publishes the destination descriptor
and independent flags together with the shared OFD generation/reference count.
Source flags, cursor, access mode, append mode and both complete inode extents
remain unchanged. Error precedence and the bounded generation-exhaustion
policy are explicit; an exhausted first free slot is not skipped in favor of
a later slot. No recoverable admission remains after the first state store.

The final three-target main Make execution passes 103590 native differential
cases, 24 native lifecycle steps, 30 protected calls and 16 independently
compiled semantic controls. Of those differential cases, 102400 also execute
the original native descriptor-prefix owner and 10240 minimum-zero cases also
execute the original full canonical owner plus flags primitive. These are
overlapping comparisons, not extra independent case counts. Sixty canonical
field perturbations include both valid and invalid graphs. A separate review
uses hand-built graphs and no campaign oracle imports for 48 total native
calls, including six protected-memory calls. Real Linux performs 1600 raw
allocation comparisons and observes flags and shared file cursors.

Fourteen actual PC/Q35 guests comprise four positive runs and ten compiled
controls. The positive basic pair uses native raw capture for 154 calls; the
separate file-exec pair retains its existing capture profile for 106 calls.
Together they execute 138 native fcntl calls, including 56 duplications and
28 F_DUPFD_CLOEXEC operations. The identical Linux/Hepta exec payload checks
that descriptor 7 closes, plain duplicates 2 and 6 survive with shared cursors,
and the final beta bytes are `UVGOEXEC`. Five failed exec requests per board
preserve all 9024 canonical/pin bytes and mappings. A control that omits the
real CLOEXEC publication fails at the new image's first descriptor check.

`validation/native-vfs-dupfd-syscalls-20261207/` retains the three original
reports, original artifacts, independent review and the earlier invalid
`/dev/null` cursor expectation. The fixture correction uses an actual regular
temporary file; the HIA source was unchanged. A later documentation correction
renames the field-perturbation group without adding execution credit.

## Native raw capture through file exec and reexec

A separate integration connects the unchanged native raw SYSCALL terminal
to actual file-backed exec and alpha/beta/alpha reexec. The original shared
raw-capture/file-exec refusal remains unchanged and is independently checked.
Only an isolated fixture selects the new callback. Its existing bounded
loader coordination remains explicit assembly.

The new HIA constructor accepts the actual 64-bit result, selected user stack
and saved registers, and builds a distinct 160-byte return frame. It takes
RIP/RFLAGS from the fields updated by the actual publisher. All geometry and
flag checks precede output writes. The original raw capture remains unchanged
through every call, including terminal exit. The selected BSS frame is live
and disjoint from the capture stack, descriptor, state and loader resources
until the unchanged terminal completes its guards, restores registers and
returns through native SWAPGS/IRET.

The host executes 616 constructor cases, including 601 comparisons with the
original native full-frame constructor, 1232 exact-boundary protected calls,
three all-inaccessible shape checks and seven compiled semantic controls.
Fourteen linked images independently bind 42 native objects each from source
through ELF64 and the actual ELF32 Multiboot image.

Twenty positive PC/Q35 executions produce 1292 raw captures, 1272 selected
returns and 20 terminal exits. They contain 44 real native publications and
44 distinct first-entry user snapshots, with 456 scalar-owner and 148
lifecycle-owner calls. Repeated snapshot reads are not additional entries.
The complete canonical/pin state, publisher receipt, 12288 materialized bytes
and actual parent/leaf mappings are checked at every successful publication;
failed exec preserves the complete old state and mapping. Real Linux executes
the identical ordinary single-exec and repeated-exec ELF bytes.

Eight controls change one actual selected return word after the first, second
or third real publication. They first prove that publication occurred, then
bind the resulting CPL3 page fault, error, CR2, RIP/RSP, flags, GS and all fifteen
GPRs to an independent hardware trace. Their 332 additional captures/returns
and 14 publications remain separate from the positive totals. User GS selector
snapshots are distinct from the actual GS-base MSR observations; the qualified
user base is fixed at zero and does not establish arbitrary TLS handling.

`validation/native-raw-file-exec-20261207/` retains the full run and the earlier
4000-byte parent payload capacity failure. Equivalent isolated stimulus
compaction brought the payload below the unchanged 3840-byte admission bound;
the failed attempt never ran a VM and contributes no execution credit.
This raw-exec composition executes the published F_SETFD/scalar and lifecycle
owners. The new canonical F_DUPFD exec composition above uses its own profile;
publishing both under one main Make does not claim they ran as one kernel.
All complete Linux gates and syscall obligations remain pending.

## Native page-fault entry and bounded demand-zero recovery

The separately locked `pf-user` compiler profile emits a direct CPL3 page-fault
entry. The fixture's IDT vector 14 points at the native HIA export. It preserves
all fifteen GPRs and the hardware error/frame, captures CR2, validates the
incoming context, exchanges GS ownership and invokes a HIA callback. The callback
returns a distinct complete frame to the native guards and IRET path. Existing
Core, kernel, RF, user-frame and syscall locks are unchanged.

The callback owns two reserved physical pages and distinct current/inactive
page tables. It validates the fixed resource extents and pairwise separation,
retains the complete original VM publisher body under a private name mapping,
zeros a reserved page, prepares the new leaf table, performs the original
atomic parent publication and CR3 reload, and resumes the same user instruction.
Actual nonpresent read/write errors 4/6 exercise this path; resource exhaustion,
present write protection, wrong ownership and selected-frame refusals retain
exact stopping evidence. The mapped exclusive capture stack, one BSP and
absence of nested/NMI entry remain explicit preconditions.

The published PFE01 campaign has 30 normal/refusal checks and 16 detected
compiler-source controls on PC/Q35. Its 48 actual processes also include two
architectural failures with zero qualification credit: a reserved-PTE experiment
produces error 12 while the documented expectation is 13. The completed PFE02
campaign repeats all 48 cases with full four-level page-walk observations,
instruction bytes and CPUID physical-address width. It preserves those two
failures and the original expectation and production guard. The exact official
and Debian QEMU sources explain error 12: the reserved-bit fault path sets RSVD
but omits the architectural P bit. This source attribution does not qualify a
corrected emulator or physical hardware. The current fixture and checker select
the completed PFE02 campaign; all earlier failure records remain intact.

The release compiler reproduces three equal native generations, two empty-PATH
rebuilds, 48 malformed-profile refusals and eight byte-identical original-profile
objects. It is byte-identical to the compiler that executed PFE01. The independent
root readback verifies all 6388 archive payloads, 24 linked ELF64/Multiboot images
and all 48 raw streams. Every observed callback preserves its complete raw176
input; admitted records bind the separate selected160, full old/candidate PTs
and zeroed physical pages. Fault-saved RF, selected-frame RF and the native IRET
binding are separate evidence from user PUSHFQ, which cannot directly observe
return-instant RF.

The main Make/CI integration was added after the original CLI campaign. Its
dry-run receipt adds no compiler or guest executions. All 29 campaign inputs
and nine frozen bootstrap inputs were reread against the published versions;
the workflow also covers all eight original-profile source comparisons.
`validation/native-pf-user-20261207/` retains the original failure, full PFE01
campaign, partial PFE02 diagnostic, complete compiler generations and explicit
source-version selection. `validation/native-pf-user-pagewalk-20261207/` adds
the complete PFE02 runs, exact source attribution and 1,109 original files.
The integration readback verifies every archive member and reports the one
subsequent Makefile include independently of the executed source snapshots.
This does not provide a general allocator/pager,
faultable user copy, Linux signal delivery, SMP, physical-hardware qualification
or full Linux acceptance.

### Separately qualified corrected emulator

The independent `qemu-10.0.13-heptakernel-pf-rsvd-p.v1` test-runtime profile
sets the missing P bit in QEMU's reserved-fault path. It keeps the original
runtime pin, native HIA entry, error mask, callback, error-13 oracle and all old
failure records. Two fresh-directory paired builds produce identical unpatched
and fixed executable hashes; the counterparts differ in one runtime source
assignment.

The full campaign executes 50 processes: 32 corrected-runtime normal/refusal
passes, 16 detected compiled defects, and two same-build unpatched controls.
The latter retain error 12, architectural FAIL and zero reserved-fault credit.
The fixed reserved cases deliver error 13 to the unchanged HIA guard, with zero
callback publication and unchanged page tables/state. All 1,325 original guest
and selected build records are retained without distributing external QEMU
binaries or source archives. See [the independent runtime profile](native-pf-rsvd-runtime.md).
This closes the identified emulator discrepancy for that bounded test profile;
it does not qualify physical hardware, general paging or whole Linux.

## Native canonical read/write coordination

`src/x86_vfs_io_syscalls.hepta` performs descriptor routing, permission and
fixed-window admission, full canonical validation, transfer-size/epoch checks,
byte copying and state publication in one ordinary Core native call. Its
38-function closure retains the complete 27-function lifecycle implementation
and original user-admission function byte for byte. Two explicit scalar adapters
retain the original route and amount arithmetic. No new compiler primitive is
introduced. The ABI is saved128/user4096/state8992 with bounded count or signed
errno encoded in u32; the remaining bridge sign-extends the result.

The final main Make host campaign has 3514 full-state/user comparisons, including
14 shape/unknown-number cases before the reference pipeline. It records actual
native oracle invocations separately: route 3500, admission 2376, canonical
owner 3531 and RAM backend 1644. An independent model checks 2448 overlapping
cases; those are not additional differential calls. Further evidence includes
25 real native lifecycle operations, 27 protected-memory calls, 15 compiled
semantic controls and 432 actual raw Linux read/write comparisons. A separate
manual-byte review makes 30 native calls, with 23 ordinary and seven protected
checks; its initial two mistaken expected bytes and correction are retained.

The actual PC/Q35 qualification has two positive and eight controlled VM runs.
The positives perform 154 native raw captures/returns and 60 new I/O calls
(44 reads and 16 writes). Every I/O observation contains immutable saved128,
complete user4096 and complete state8992 before/after. Errors, zero count and
EOF preserve both mutable views; positive transfers have a bounded write set.
The linked fixture omits the old standalone route/admission/RAM exports.

`validation/native-vfs-io-syscalls-20261207/` retains all original executions,
inputs, emitted objects, linked images and development runs: 787 payloads plus
their manifest. Independent root readback checks every payload, 165 complete
native-object bindings across five ELF64/Multiboot images, ten raw streams and
all 176 positive/control I/O records. It rereads the 28 host and 121 guest
inputs and verifies both CI trigger lists cover all 121 unique repository
inputs. The final main Make and CI bytes are retained separately from later
work. These readbacks add no VM or host-subject execution credit.

The user window must already be mapped and disjoint from the exclusively owned
state. This increment does not qualify executable-pin integration, arbitrary
faultable copying, concurrent unmap, SMP, general ssize_t, or the separate
native openat/exec composition. Full Linux acceptance remains HOLD.

## Native openat through actual file exec/reexec

`src/x86_vfs_open_syscalls.hepta` replaces the bounded staged openat coordinator
with one native Core call. Its immutable q224 contains the actual saved128 and
original dynamic namespace96; it reads the fixed user4096 and publishes into
exclusive state8992 or state9024. HIA captures the pathname, validates the full
canonical graph and namespace, selects the lowest FD/OFD, checks generations,
preserves error order, validates the optional executable pin, enforces ETXTBSY,
and performs O_TRUNC/allocation. All admission completes before publication.
The 9024 pin remains read only; the 8992 shape never reads beyond its end.

The closure has 26 functions and 124 blocks, with 35,050 native text bytes.
Fifteen canonical helpers retain their original bodies with private names;
namespace, component and pin helpers have explicit view/offset adapters. The
remaining assembly copies the explicit 224-byte packet, passes the three views,
sign-extends the bounded result and enters the outer dispatcher. Shared arch
sources and the original unsupported raw-capture/file-exec guard are unchanged.

All three final main Make targets pass. Host evidence has 6045 complete-state
differential cases, 64 protected-memory calls and 16 compiled semantic controls.
The Linux worker makes 138 openat comparisons within 384 actual raw operations;
three host-kernel pathname/full-capacity ordering differences remain explicit.
A real process executes a private writable ELF for the executable-pin probes.
The initial EACCES probe failure and its exact observer source are retained;
the corrected fixture does not change production HIA bytes.

Six basic workloads on PC/Q35 produce 12 positive runs, 918 raw captures/returns
and 150 openat calls with complete 8992-byte state comparisons. Six compiled
controls on both machines add 12 detected runs, 398 captures and 112 openat
observations. The separate actual raw exec/reexec composition performs 20
positive runs, 1292 captures, 1272 selected returns, 20 terminal exits and 44
real exec publications. Its 300 openat calls compare full state9024, including
76 ETXTBSY results and unchanged pin bytes. There are 44 distinct new-ELF entry
snapshots and 694 subsequent snapshot reads; these are separate measurements.

`validation/native-vfs-open-syscalls-20261207/` retains 2630 original payloads
plus their manifest, including all four development campaigns. Independent root
readback verifies every original, 852 complete native-object bindings across
22 ELF64/Multiboot images, all 44 raw streams and 562 openat observations. It
rereads the 25 host, 139 basic and 160 exec inputs and verifies that CI covers
all 176 unique repository inputs. A separate review makes 44 direct native
calls using manually constructed bytes: 33 ordinary and eleven protected.

This qualification composes the new openat entry with the original raw terminal,
selected exec frame, scalar/F_SETFD and dup/close entries. The canonical F_DUPFD
and separate single-call read/write owner retain their own profiles. General
namespace, faultable user pointers, concurrent mutation, process-owned lifetime,
fallible exec rollback and full Linux acceptance remain open.

The exact published-tree checkpoint after these increments is
`3cb9859b9a576dd2a44244b4ce8167988db90453`: 283 HIA sources and 40 non-HIA
target sources. `validation/native-integration-checkpoint-20261207-v3/`
materializes 389 exact published Git files and one explicit progress-ledger
override. Parallel exec-IO, positional-IO and scalar-linker work is excluded.
The unchanged closure checker and its malformed/false-completion controls
retain HOLD for all 17 full gates, 422 syscall-table rows and 347 source-family
obligations. No full status or target scope is relaxed.

## Native HIA scalar object linking

The separate `hepta.hia.program.link-scalar.v1` compiler profile admits explicit
typed scalar imports and exports, with at most six non-unit scalar arguments
and zero or one scalar result. Native HIA emits actual undefined function
symbols, E8 calls and R_X86_64_PLT32 relocations with addend -4. The independently
compiled `src/hia_scalar_prelink.hepta` reads complete real ELF objects and
checks canonical section layout, metadata-to-symbol binding, exact signatures
and effects, relocation operands/counts, unique providers and an acyclic object
dependency graph. It is an ordinary user-space host tool, not a kernel runtime.

The profile forbids alloc, owned values and borrowed views across objects, and
provides no C runtime exception. GNU ld performs the admitted relocations; the
qualification compares every source object text to linked and loaded bytes,
allowing only declared rel32 operands to change. The gate's structural/type
claims still trust the controlled compiler's source/object identity. Formal
compiler correctness, hostile jointly forged code/metadata and general object
provenance are not proved.

Both main Make targets complete successfully. The locked native producer and
three successors emit four identical 762,835-byte compiler executables. Seed
and successor HIA differ only in their explicit first-line header. Only the
independent compiler-source profile uses 192/2048/10000 function/block/instruction
capacity; ordinary Core and link payloads retain 128/1536/8192. The original
Core lock is unchanged, and 18 recorded inputs compare complete outputs and
refusals, including each exact capacity and first refused size.

Final qualification performs four actual cross-object call profiles and seven
vectors, fourteen compiler refusals, and sixteen native prelink observations.
Four separately compiled HIA emitter defects produce wrong addend, metadata
symbol index, name or call count while keeping the subject text identical;
the native gate rejects each precisely. All complete ELF bundles are mapped
read only. No guest or privileged subject runs are involved.

An additional independent review compiles three new objects with multiple
exports, repeated imports, a two-level/shared dependency and a u8 return. All
six object-order permutations produce the correct native topological result;
five real high-bit/wraparound scalar vectors match. Only the five declared
external call operands change at link, and all loaded text matches the ELF.

`validation/native-hia-scalar-link-20261207/` retains 1078 original final and
development payloads plus 35 separate independent-review payloads. Root readback
verifies every original, compiler generations, native gate records, original
Core outputs, all 22 live inputs and both complete CI trigger lists. It adds no
execution credit. Scalar linking does not yet admit the default three-view
entry to this scalar profile or a combined VFS owner. The subsequent separate
[borrowed-view profile](native-hia-borrowed-link.md) qualifies synchronous view
arguments without changing this retained scalar contract. Full Linux acceptance
remains HOLD.

## Execution-pin I/O: completed host evidence

`src/x86_vfs_exec_io_syscalls.hepta` adds a separate 9024-byte state profile to
native read/write. Its 41 functions retain the complete prior 38-function I/O
closure byte for byte, with a new public entry and two explicit typed pin
adapters. The additional checks reject malformed pins and active writable OFDs
as inconsistent internal state with EIO; the latter is an explicit strengthening
of this bounded profile, not a Linux write/ETXTBSY claim. Every pin byte remains
read only, and ordinary earlier FD and user-window errors keep their precedence.

The retained completed host campaign has 3195 full-state/full-window differential
cases, 30 protected-memory calls, 11 normally returned compiled controls and
432 actual Linux I/O comparisons with an inactive pin. The one attempted PC
guest failed the existing capture fixture's stack-canary check on the first
syscall of its new program, before entering the new I/O implementation. The raw
stream has 39 captures, 38 admitted/returned frames and one exec publication;
the new I/O observation file is empty. Q35 and guest controls did not run.
This increment therefore has zero qualified guest runs and no main Make or CI
integration. The five unfinished guest files are archived development inputs,
not published runtime sources.

An automatic safety review interrupted further work on that guest branch.
Subsequent collection and root review only read/hash existing bytes, inspect
ELF sections and compress evidence. No further compilation, target calls or
VM execution occurred. Independent root readback verifies all 505 payloads,
17 object/shared-text pairs, all 38 original function bodies, the three new
function adaptations, 29 recorded live host inputs and four tool identities.
It also independently parses the failed raw stream and confirms exit 35 and
zero new I/O bytes. These checks add no native/VM execution credit.

See [the exact scope](native-vfs-exec-io-host.md) and
`validation/native-vfs-exec-io-host-20261207/`. Full Linux acceptance remains HOLD.

## Execution-pin I/O: actual guest composition

The subsequent PC/Q35 campaign closes the specific guest gap above without
changing the original HIA implementation. Correct phase-specific stack canary
addresses retain both exact checks. Twelve guest runs pass their declared
expectations: two normal executions, two canary refusals, four malformed-pin or
active-writer refusals and four detected compiled HIA controls. The normal
guests observe 142 raw captures and 26 native I/O calls; all 12 runs perform an
actual executable publication. Complete state/user/input bytes and selected
frames are retained. The same 3605-byte ELF also executes on host Linux 6.18.64.

A fresh host campaign again passes 3195 complete comparisons, 30 protected
calls, 11 compiled controls and 432 actual Linux I/O comparisons. The previous
failed guest and its zero-credit receipt remain unchanged. The new Make targets
and dedicated CI workflow are wired to the actual guest campaign. These are
local execution results; the workflow definition does not establish remote CI.

See [the current guest qualification](native-vfs-exec-io-syscalls.md) and
`validation/native-vfs-exec-io-guest-20261208/`. The dated suffix is UTC; the run
occurred on December 7 in America/New_York. Positional I/O, combined native
openat, faultable copying and general ownership remain outside this increment.
All whole-Linux gates remain HOLD.

## Execution-pin positional I/O: native owner and actual exec

The earlier sequential entry has a separately retained
[error-order audit](native-vfs-io-error-order-audit.md): 100 native calls and 76
actual Linux comparisons expose 24 numerical-address/shared-cursor differences.
The pure/read-only admission repair and its guest requalification are still
pending. No earlier limited campaign is reclassified as full compatibility.

The new 9024-byte positional owner reads the original R10 argument and performs
descriptor, numerical-user, positive-offset, mapped-window, graph and pin checks
before direct transfer/publication. All FD/OFD and pin bytes remain unchanged;
reads preserve the complete state, while writes publish only the selected
inode. The fixed four-level numerical boundary and Linux error ordering are
separate from the stricter complete-window admission policy.

Host qualification passes 6447 complete-state calls, 3752 additional independent
object-model calls, 18 protected-memory checks, 13 distinct compiled controls
and 2160 actual Linux raw-syscall comparisons. The PC/Q35 campaign passes 18
processes: two normal executions, four state refusals, and six distinct compiled
defects on each board. The normal runs observe 142 raw captures and 36 native
positional calls, including 30 after exec. Every campaign process reaches an
actual executable publication; the same 3734-byte ELF also executes on Linux.

The wrong numerical-address/positive-overflow ordering was reproduced on real
Linux and in a pre-fix guest before publication. All original failures remain
retained. The final guest and host snapshots have identical production source
and native text; a separately recorded host-only checker refinement regenerates
the six guest control sources byte-for-byte. Make/CI integration and artifact
readback add no target execution. See
[the positional contract and evidence](native-vfs-exec-pio-syscalls.md).
General faultable copying, concurrent ownership, combined native openat and
whole Linux remain unqualified.

## Canonical ftruncate: one native owner after actual exec

`src/x86_vfs_truncate_syscalls.hepta` admits a complete saved request, reply and
8992/9024-byte canonical state, preserves Linux negative-length/FD/write-mode
ordering on valid states, validates the complete graph and optional executable
pin, and publishes a bounded resize. All FD/OFD bytes, offsets and pin bytes
remain unchanged. Malformed state and impossible executable writers have an
explicit internal `EIO` contract; they are not ordinary Linux `ETXTBSY` cases.

The final host campaign passes 2326 complete-state comparisons, 648 original
native owner comparisons, 546 Linux raw syscalls, 35 protected-memory calls and
16 normally returning compiled defect controls. The final guest campaign runs
22 PC/Q35 processes, all entering the actual file-backed ELF before their
declared positive, state-refusal, canary-refusal or compiled-control outcome.
The normal pair observes 128 raw captures and 28 native ftruncate calls,
including 26 after exec. The identical static ELF also executes on host Linux.

The qualified truncate transport calls one native owner, without the previous
plan/copy/RAM-truncate/commit bridge. Assembly still transports views and owns
outer dispatch; other operations retain their own paths. The first guest
campaign's independent defect-predictor failure is retained with all raw
artifacts; the predictor repair did not change production HIA. The second and
final campaigns pass without adding repeated coverage credit. See
[the exact ftruncate contract](native-vfs-truncate-syscalls.md) and
`validation/native-vfs-truncate-20261208/`. Syscall 77 remains `IN_PROGRESS`;
general storage, resource limits, metadata side effects, shared ownership,
x32 and full Linux remain unqualified.

## Native HIA borrowed views across separately compiled objects

The separate `hepta.hia.program.link-views.v1` profile emits named exports,
typed synchronous imports and real ELF call relocations for scalar arguments
and read-only/mutable borrowed views. Each view carries its pointer and length;
the admitted calling convention uses at most six SysV register words. The
native HIA prelink gate checks complete signatures/effects, canonical object
structure, exact symbol and relocation contracts, unique providers and an
acyclic import graph before the external linker is invoked.

Four native compiler generations are byte-identical. The final campaign
records 23 compiler refusals, 38 native gate observations, 29 malformed-input
checks at inaccessible memory boundaries, 22 call profiles with 86 actual
cross-object invocations, eight distinct compiled compiler defects, and 27
exact legacy Core/scalar output and refusal comparisons. Original development
failures and every final input remain in
`validation/native-hia-borrowed-link-20261208/`. An independent review added
the malformed parser boundary matrix before final qualification.

This profile preserves the scalar profile's original contract and does not
add a general runtime alias detector: externally supplied views must already
be valid, disjoint where mutable, and stable for the synchronous call. Owned
values, allocation, returned borrows, arbitrary external code provenance and
general process/SMP ownership remain outside this qualification. The compiler
campaign itself contains no guest execution. See
[the borrowed-view contract and exact evidence](native-hia-borrowed-link.md).

## Work still required for the full target

1. Continue adopting the integrated privileged HIA backend beyond the executed
   PIC/PIT, IDT, TSS, CR3, MSR setup and anonymous user-return paths. Adopt the
   qualified full user-frame return in remaining callers and replace native
   entry/register-capture and bootstrap bridges.
2. Extend the executed sequential/positional I/O and descriptor/ELF paths to
   a general namespace, process-owned FD/OFD lifetime, general exec semantics,
   old-image removal and fallible loader rollback. The existing ELF transition
   uses an explicit private opcode and a pre-admitted second image; the published
   file-backed execve path is qualified only for its bounded single-owner
   profile. Extend
   native physical allocation into general user mmap/munmap ownership.
3. Extend the composed seven-protocol device path, bounded native burst service
   and actual Linux TCP counterpart into general Hepta socket data flow.
   Qualify shared IRQs, arbitrary queue pressure, dynamic resource allocation,
   IOMMU isolation and physical devices.
4. Complete memory ownership/concurrency, scheduler/process lifecycle, signals,
   security isolation, persistent VFS/storage and all architecture/driver
   requirements in the original ledger.
5. Integrate the complete pinned source/Kconfig/UAPI inventory and run upstream
   tests and unmodified userspace on the same frozen kernel candidate.

Component reports remain scoped to their actual execution. Neither a green
component workflow nor the new integration tree satisfies the full Linux gate
by itself. Experimental compiler profiles must keep their own exact source,
compiler, verifier and image identities until adoption is qualified.
