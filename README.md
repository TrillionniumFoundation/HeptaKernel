# HeptaKernel

## Current HIA component checkpoint

This checkpoint indexes twenty-nine qualified component scopes. Each result is tied to its
original source, compiled object and retained native evidence. The project still
has **17 whole-system gates** (12 in progress, five not implemented), **422 x86
syscall-table rows** (39 in progress, 383 not implemented) and **347 source-family
obligations**. `full_rewrite_complete` and `inventory_complete` remain false.
[Current blockers](compatibility/hia-rewrite-blockers-8180.json).

The [Ethernet IPv6 source update](validation/net-ethernet-ipv6-loopback-source-8180/root-adoption.json)
adds loopback-source refusal to all five maintained HIA admission definitions.
Its sole new static observation passed: 47 complete files retain their identities,
all source composition relations match, and 105 other function occurrences remain
unchanged. The existing Ethernet destination and refusal ordering are preserved.
These source identities still require compilation and runtime qualification;
previous native observations apply only to their original source versions.

The new [resident statx HIA component](validation/resident-vfs-statx-source-8180/README.md)
implements syscall 332 admission and a complete 256-byte output for the existing
bounded RAM-file profile. Its result mask is 0x71f; unsupported time, mount, DIO
and other fields remain zero with their support bits clear. The [sole new static observation](validation/resident-vfs-statx-source-8180/actual-01/root-adoption.json)
checks 26 functions, 139 blocks, 576 operations, 8,194 complete
metadata outputs, 5,037 mask/flag pairs, seven abstract buffer placements and
eight refusal controls. All 28 complete input afterreads match.

A separate [statx frame-routing candidate](validation/resident-vfs-statx-frame-source-8180/README.md)
adds the 332 path while preserving 70 old function bodies and embedding all 26
statx bodies. Its full-width errno reaches raw RAX through the existing adapter;
the frame's u32 return remains a transport status. The frame can update its
packet and staging context even when the statx unit rejects. This source
candidate still requires profile/compiler, object and runtime qualification;
the existing default frame and component-scope counts are unchanged.

The [resident dispatcher and bridge](validation/resident-vfs-statx-dispatch-source-8180/root-source-adoption.json)
now route syscall 332 to the existing statx component. The [resident frame connection](validation/resident-vfs-statx-frame-connection-source-8180/root-source-adoption.json)
keeps 97 old complete functions and the local raw-frame statx path, while connecting
the resident entry through the new bridge. Full u64 errno values remain separate
from the frame transport's u32 status.

The [metadata-routing successor](validation/resident-vfs-metadata-routing-source-8180/root-source-adoption.json)
adds stat, fstat, lstat and newfstatat (4, 5, 6, 262) while retaining the 22 existing
number classes. It reuses the existing bounded RAM-file providers and their
144-byte outputs; statx retains its separate 256-byte output. The successor and
its predecessor export the same dispatcher name, so a future link must select
one provider. Source and independent reviews are adopted; object, caller,
physical-memory and runtime qualification remain open. Packet and staging writes
can still occur before an errno return.

The [PIT timespec64 source candidate](src/x86_apic_pit_reference_timespec64.hepta.in)
preserves all twelve original PIT/APIC functions and connects checked time64
admission to the full existing f11 result. Its [sole static result and independent review](validation/apic-pit-reference-timespec64-source-8180/actual-01/independent-review/root-adoption.json)
cover 58,977 integer intervals, 176,931 endpoint/midpoint comparisons,
1,377 admission vectors and nine refusal controls; all sixteen complete checker
input pairs match. Admission accepts 857,372 through 50,285,706 nanoseconds.
The original 1,024-cycle latch tolerance and iteration-count poll budget remain;
this result establishes neither elapsed-time minimum nor device qualification.

The [TCPv6 epoch-formula source candidate](validation/tcp6-retransmit-epoch-formula-source-8180/root-adoption.json)
replaces seven returned epoch constants with bounded arithmetic while preserving
the total result for all u64 inputs and seventeen other complete functions.
Its 32-second and default 60-second thresholds are 649 and 1,215 epochs.
The separate [rolling-clock HIA candidate](validation/tcp6-retransmit-clock-rolling-source-8180/root-adoption.json)
keeps 1..512 record slots while giving the global epoch its own limit through
UINT64_MAX-17. Four functions change and twenty-four remain byte-for-byte equal.
The new preparation export has three arguments. An observable deadline requires
origin+threshold<limit, because the terminal epoch is already stopped. Existing
read-count and device/ownership limits still apply. Its [first fixed static observation](validation/tcp6-retransmit-clock-rolling-source-8180/static-01/actual-01/root-adoption.json)
passed with 131,328 capacity/slot pairs, 7,158 epoch representatives, 1,536 retained-window
checks and 12 refusal controls. The complete original terminal, report and streams bind
17 outer file pairs and 12 method input pairs. The [independent saved-result review](validation/tcp6-retransmit-clock-rolling-source-8180/static-01/actual-01/independent-review/actual-01/root-adoption.json)
is adopted: 25 complete input pairs, the full original records, 42 deadline endpoints
and all 12 saved refusal records agree. The original campaign was not replayed.

A [new rolling elapsed-timespec64 HIA candidate](validation/net-pit-rolling-elapsed-timespec64-source-8180/independent-review/root-adoption.json)
uses quotient/remainder decomposition for the full admitted epoch range. Its
two functions and eleven blocks write a normalized 16-byte pair; every implemented
intermediate fits u64 and seconds fits signed64. The old 512-quota component
remains unchanged. Both new candidates retain separate compiler, caller and
runtime qualification work.

The [deadline preparation source](validation/tcp6-retransmit-clock-deadline-source-8180/root-source-adoption.json)
now connects the minimum-limit helper to the rolling initializer. Its explicit four-argument
entry takes `state, capacity, latest_origin, configured_rto`, returns 0 on pure-helper
refusal and otherwise preserves `f10`'s full result (normal success 1, failure 0).
All thirty inherited functions remain byte-identical. Strict headroom is conditional
on the actual future origin and normalized RTO staying within those caller-supplied
bounds; no zero origin or actual four-argument fixture transport is assumed.

The [clock-to-TCP source entry](validation/tcp6-retransmit-clock-sample-source-8180/root-source-adoption.json)
now takes three views through the existing kernel-buf profile's six argument
words. It validates shapes and operation before one clock sample, passes a normal
epoch directly to the original TCP state machine, and preserves full u64 clock
errors plus the original u32 TCP result. All 23 inherited functions are unchanged.
Its independent review binds the existing complete generated compiler source and
view-export hooks; this exact new source has not been compiled or called. Sampling
does not advance the epoch, and PIC/PIT or clock-state effects can precede a later
TCP rejection. Strict deadline headroom is still a caller obligation for this original
entry. Its [guarded successor](validation/tcp6-retransmit-clock-sample-bound-source-8180/root-source-adoption.json)
now checks the actual TX_DONE arm and prospective phase-one ACK transitions before
the first TCP store. It uses the exact future RTO, preserves all 24 parent bodies,
and keeps the original 432-byte arm and 2,394-byte ACK write blocks unchanged.
For stable admitted L, its check is exactly E + T(RTO) < L; quiet and phase-zero/two
ACK paths gain no new deadline refusal. Complete source and independent reviews are
adopted. Existing imported phase-one timers still need a valid initial deadline,
and the split-u32 limit read requires stable state. This candidate has not been
compiled or activated in the default caller.

The [standalone full-width fixture adapter](validation/tcp6-retransmit-clock-bound-call-source-8180/root-adoption.json)
adds a 949-byte NON-HIA rt_call_bound routine. It validates the full-u64 operation
and output slot before memory access, supplies three views in six registers,
copies the saved submission ticket only for TX_DONE, and preserves all RAX bits
across normal return. Its header writes precede the HIA guards, so later refusal
is not a whole-invocation zero-write claim. Independent review and ROOT's fixed
source relations are adopted. A wrong old-clock length/SHA in the initial input
manifest is corrected by exactly two scalar changes; all 31 dependency identities
now match and the original failed metadata remains in revision history. The three
old caller sites still use rt_call/EAX. Explicit rolling L initialization, storage
and legacy link references, named kernel-buf selection, full-u64 and retained-ring
observation, exact assembled objects and runtime qualification remain separate
blockers. No default fixture selects the new include.

Four further HIA source interfaces have complete independent source review:

| Source interface | Implemented contract | Remaining qualification |
| --- | --- | --- |
| [Minimum retransmit epoch limit](validation/tcp6-retransmit-epoch-limit-source-8180/root-independent-source-adoption.json) | For every u64 origin and RTO input, return the least admitted limit `origin + threshold + 1`, or `UINT64_MAX` when it cannot fit. The extra epoch preserves strict observability. | Compiler/profile, caller and runtime |
| [Retained snapshot record](validation/net-pit-rolling-snapshot-record-source-8180/source-revision-02/independent-review/root-adoption.json) | Validate the complete 114,816-byte snapshot and global record stamps; reject overwritten labels before returning a bounded record offset. | Compiler, immutable snapshot provenance and runtime |
| [Retained frame copy](validation/net-pit-rolling-snapshot-frame-source-8180/root-adoption.json) | On normal success copy exactly 160 frame bytes; short-output and invalid-record refusals perform no output stores. | Compiler, exclusive physical output and runtime |
| [Retained interval to timespec64](validation/net-pit-rolling-snapshot-interval-source-8180/root-independent-source-adoption.json) | Validate both retained endpoints, require `last < limit`, then write a normalized 16-byte pair. At most 512 records remain: `last-first <= 511`, at most 510 credited windows, and a maximum duration pair of 25 seconds plus 208,023,587 nanoseconds. | Compiler, common clock generation, physical timing premises and runtime |

These interfaces preserve the old default callers. Longer clock lifetime does not expand
a single snapshot's retained history; an overwritten origin is refused. Source review
does not increase the qualified component, syscall or whole-system totals.

| Component | Actual finite validation | Contract and evidence |
| --- | ---: | --- |
| Bitmap zero/fill | 3,842 calls | [Word-rounded mutable view](docs/linux-bitmap-initialize.md) |
| Bitmap empty/full | 8,410 returns + 8 expected traps | [Downstream recovery](docs/linux-bitmap-empty-full-downstream-recovery.md) |
| Packed bitmap set/clear | 23,424 calls | [Exact bit ranges](docs/linux-bitmap-range-packed.md) |
| Packed copy/complement | 40,703 calls | [Three checked exports](docs/linux-bitmap-copy-complement-packed.md) |
| Packed in-place left/right shift | 53,240 calls | [Both directions and refusal paths](docs/linux-bitmap-shift-inplace-packed.md) |
| Word-rounded in-place OR/XOR | 161,770 calls | [Full-word tail semantics and disjoint views](docs/linux-bitmap-logic-inplace-words.md) |
| Linux time ordering/ranges | 1,523,456 calls | [Eleven pure exports](docs/linux-time-predicates.md) |
| Word-rounded in-place bitmap AND/ANDNOT | 162,034 calls | [Masked tail, disjoint views and canonical Boolean result](docs/linux-bitmap-and-inplace-words.md) |
| Linux rational best approximation | 78,128 calls | [Linux continued fractions, zero-bound semantics and checked output](docs/linux-rational-best-approximation.md) |
| Linux CRC32 LE/BE and CRC32C | 49,065 calls | [Three raw CRC states, read-only views and streaming composition](docs/linux-crc32.md) |
| Linux lcm / lcm_not_zero | 244,402 calls | [LP64 unsigned overflow, zero cases and exact arithmetic](docs/linux-lcm.md) |
| Linux CRC16 | 222,310 calls | [All u16 initial states, narrowed carrier and streaming semantics](docs/linux-crc16.md) |
| Linux bitrev8 / bitrev16 / bitrev32 | 790,752 calls | [Exact low-width reversal, u32 carriers and involution checks](docs/linux-bitrev.md) |
| Linux Ethernet CRC / CRC LE | 396,574 calls | [Typed CRC32 and bitrev composition with unchanged provider objects](docs/linux-ether-crc.md) |
| Linux standalone GCD | 244,588 calls | [LP64 Euclid, independent oracle and complete linked bytes](docs/linux-gcd-native.md) |
| Linux integer square root | 524,477 calls | [LP64 floor square root and boundary checks](docs/linux-int-sqrt-native.md) |
| Linux software hweight8/16/32/64 | 1,945,808 calls in the retained original run | [Existing LP64 native and fixed bit-vector results](docs/linux-sw-hweight-validation.md) |
| Linux generic multiply-add-divide | 47,950 returns | [Wide intermediate and saturation](docs/linux-generic-mul-add-div.md) |
| Linux ffs / fls / fls64 | 699,840 returns | [Zero behavior and exact bit positions](docs/linux-bit-scan.md) |
| Linux reciprocal descriptor / divide | 284,263 returns | [Packed descriptor and unsigned quotient](docs/linux-reciprocal.md) |
| Linux swab32 / swab64 | 3,556 returns in the retained original run | [Unsigned byte reversal](docs/linux-swab.md) |
| Linux unsigned integer power | 2,531 returns in the retained original run | [Wrapping u64 power](docs/linux-int-pow.md) |
| Checked Linux word-array jhash2 | 37,632 backed returns + 48 separate raw FFI probes | [Checked extent and full u64 return](docs/linux-jhash2-checked.md) |
| Linux fixed-word jhash 1/2/3 | 56,832 complete returns | [Unsigned words, wrapping seed and full machine return](docs/linux-jhash-words.md) |
| Linux signed nanoseconds to timespec64 / old-timeval64 | 312,840 typed calls | [Signed floor normalization, short-view precedence and complete allocation checks](validation/linux-ns-time-pair-native-8180/actual-01/README.md) |
| HIA ready selector using fls64 | 345,052 calls; 7,100 scalar-mask cycles | [Explicit provider composition, idle/invalid results and complete linked bytes](validation/x86-ready-bit-scan-native-8180/actual-01/README.md) |
| PIT epoch elapsed lower-bound timespec64 | 264,120 typed calls | [Same-generation precondition, rational oracle and complete backed allocations](validation/net-pit-elapsed-timespec64-native-8180/actual-01/README.md) |
| Linux generic checked integer hash | 479,625 complete returns | [Original finite native results and full artifact custody](validation/hia-hash-libexec-ci-8180/actual-01/README.md) |
| Checked Linux byte jhash | 60,312 backed returns + 48 separate original raw FFI observations | [Byte hash contract, complete returns and linked bytes](validation/hia-hash-libexec-ci-8180/actual-01/README.md) |

The first three ordinary C units each used existing HIA objects and one fresh GCC
compile/link driver followed by one finite unit process. Time-pair validation
checked 2,476 HIA text bytes and 672 metadata bytes; the ready composition
checked both complete modules, 3,204 HIA text bytes, 1,664 metadata bytes and
its sole external CALL relocation. The PIT composition checked 4,016 HIA text
bytes, 1,344 metadata bytes and one time-pair provider CALL. All original files, terminal outputs and
independent byte reviews are retained. These are finite component results;
kernel time callers and scheduler integration remain open.

A new [checked Linux time64 source](src/linux_timespec64_checked.hepta.in)
adds four HIA functions for validity bounds and checked nanosecond conversion.
Its [complete static result](validation/linux-timespec64-checked-source-8180/README.md)
checks 16 blocks, 45 operations, exact Linux saturation boundaries, eight-byte
output confinement and six source-refusal cases. Its validity predicate is now
composed by declaration-only copying into the separate PIT source candidate below.
Compilation and production-caller activation remain open; the existing 29 indexed
component scopes and all seventeen whole-system gates are unchanged.

The actual source caller in `src/x86_native_ready_claim.hepta` now follows
`f0 → f2 → f3`, using the qualified ready selector and Linux `fls64`
bodies. One existing call target changed; the original public `f0/f1`
exports, claim guards and atomic operations remain unchanged. The exact new
arithmetic slice compiled twice to identical 3,152-byte objects, and a fourth
ordinary C unit passed **345,052 calls**, including 7,100 complete scalar-mask
cycles. Its complete 2,067 text bytes and 352 metadata bytes were checked in
the linked executable. This adapts an already counted component; the indexed
scope count remains twenty-nine.
[Source caller adoption](validation/x86-ready-claim-bit-scan-adoption-8180/source-relations.json),
[actual exact-slice execution](validation/x86-ready-claim-selector-unit-8180/actual-01/README.md).

The complete kernel-profile module now compiles twice to identical **6,888-byte
objects** using a newly rebuilt kernel compiler. Its **844,026-byte compiler**
output matches the full SHA-256 recorded in the historical build log. The
reconstruction matches the complete historical source hash, with only the
explicit compiler-input profile line changed for the new build. Independent
review checks all seven object sections, four symbols, public wrappers and
1,025 instruction boundaries; the `f0 → f2 → f3` calls are present, with no
undefined symbols or external relocations. All **34 original build files**
are retained. These four additional host compiler calls add no native unit,
component scope or whole-system gate closure. Atomic claim concurrency and
scheduler runtime behavior remain open.
[Complete compiler and module build chain](validation/new-kernel-compiler-pairs-8180/README.md).

The [ready-selector caller changes](validation/ready-selector-next-nine-source-8180/ADOPTION.md)
are now adopted in both batches: eleven source variants followed by nine,
covering **14 distinct kernel module paths**. The second batch changes 23
selected call targets and preserves public interfaces, guards and atomic
operations. Across both batches, **40 original HIA compiler calls** produced
twenty identical object pairs. Six module paths were updated in both batches;
these counts do not mean twenty distinct modules. The matching helper and
**23 actual object-digest literals in ten tests** were adopted atomically
with the second batch. Complete source inverses preserve every other test
byte, and the new helper passed thirteen pure data calls. Old native and
guest test scripts were not executed.

The [exact new stack data review](validation/ready-selector-next-nine-stack-data-8180/README.md)
finds only three changed call operands, twelve bytes in the complete
73,120-byte object. The conditional bound remains **15,136 bytes against
15,352 bytes**, with 216 bytes remaining; the path through the new selector
uses 13,568 bytes. This bound requires a normal synchronous nonnested call,
intact control flow and caller memory disjoint from the active stack.
General stack, IRQ, alias and scheduler runtime acceptance remain open.

The [unsigned source relation](validation/ready-selector-source-bdd-8180/original-ci-01/README.md)
passed locally and in the original first-attempt GitHub CI: **2,080 valid
count/cursor pairs, every 64-bit mask**, plus the unsigned guard and fls64
relations. Complete results differ only in the three input paths and elapsed
time. Both observations use the same checker and do not establish general
compiler or machine-code correctness. The twenty-nine indexed component
scopes and all seventeen whole-system gates retain their existing status.

The [final fixed-family source audit](validation/ready-selector-family-final-source-audit-8180/README.md)
now closes all **23 remaining internal old-selector calls** within its 21
complete source files. It checks 282 functions and 308 typed calls, including
15 canonical pairs in the caller family. The 38 retained old definitions
and three public reference exports remain explicitly accounted for; external
reference callers and full-kernel behavior are outside that source-only
result.

The [fixed helper machine relation](validation/ready-selector-helper-block-proof-8180/README.md)
now covers **328 instructions, 13 HIA blocks and 339 control-flow edges**
in the exact 1,998-byte f38/f39 pair. The latest original invocation passed
after review closed five model/contract findings, including lossless branch
immediates, block-boundary control state and isolation from read-only return
cells. The relation requires the stated valid memory, complete activation
nonaliasing, normal CALL/RET, CET-disabled and no-interference premises.
Those concrete runtime premises remain unobserved.

The [flags check](validation/ready-selector-helper-flags-dataflow-8180/README.md)
accounts for all 20 flag reads at 19 consumers, and the
[complete source join](validation/ready-selector-source-machine-join-8180/README.md)
binds both helper bodies to the canonical BDD inputs through exactly three
name changes. The [saved machine/flags join](validation/ready-selector-machine-flags-join-8180/README.md)
now relates all 339 edges and 42 flag-read occurrences to those exact results.
The [actual legacy-source join](validation/ready-selector-actual-legacy-source-join-8180/README.md)
also checks the complete old f13/f27 bodies against the canonical legacy input.

The [three actual CALL bindings](validation/ready-selector-three-callsite-abi-8180/README.md)
and [independent review](validation/ready-selector-caller-abi-independent-review-8180/README.md)
connect 24 bytes of argument payload, the eight-byte return and all 19 incoming
block parameters at f12.choose, f10.preempt and f31.choose. The complete
child activation includes saved control and nested f39 storage.
The [complete callgraph/stack join](validation/ready-selector-caller-stack-link-8180/README.md)
recomputes all 33 frame weights and 42 calls: the conditional upper bound
remains 15,136 bytes against the declared 15,352-byte limit, with 216 bytes
of margin. This is a static bound under the recorded premises.

The [caller source guards](validation/ready-selector-caller-source-contracts-8180/README.md)
now connect to an actual [fixed prefix relation](validation/ready-selector-caller-prefix-refinement-8180/README.md)
for 760 instructions over 4,675 bytes: all assignments, branch predicates,
parallel copies and nine checked-shift boundaries agree across 12 HIA blocks.
The [independent review](validation/ready-selector-caller-prefix-independent-review-8180/README.md)
and [proof/flags/bytes join](validation/ready-selector-prefix-evidence-join-8180/README.md)
connect all 781 edges and 118 path-specific flag reads to the independently
checked 46 CF/ZF origin pairs. The complete original 7,703,042-byte proof and
its 19 original custody members are retained.

The nine source shift domains are now lifted through the conditional
prefix relation. Standalone f31's checked shift traps exactly when
`((packed >> 32) & 63) == 0`; the guarded upstream source chain excludes it.

The [complete fixed f31 relation](validation/ready-selector-complete-f31-refinement-8180/README.md)
now covers all 331 instructions / 1,999 bytes, six blocks, 44 source statements
and 343 edges. It composes the exact full-u64 helper contract, forgets volatile
registers and flags, and checks the result reload, seventh shift and both
returns. The independent review binds the complete original result; ROOT
read all 39 original archive members. The initial schema failure is retained.
The [complete flags analysis](validation/ready-selector-f31-flags-8180/README.md)
forgets all six returned flags and establishes a unique defining writer at
each of the 21 CF/ZF read sites.
The [saved proof/flags join](validation/ready-selector-f31-proof-flags-join-8180/README.md)
binds all 66 path-local flag reads to those 21 origins without evaluating
machine code or replaying either original producer.

The [common source contract](validation/ready-selector-f31-source-contract-8180/README.md),
[six original object bindings](validation/ready-selector-f31-six-object-binding-8180/README.md)
and [conditional relocation argument](validation/ready-selector-f31-family-relocation-8180/README.md)
connect the same source behavior to six exact caller/helper layouts.
The [f12 source effect contract](validation/ready-selector-f12-atomic-source-scope-8180/README.md)
identifies the CAS address, expected and desired words and the guarded
0/65/66 return cases. The [f12 suffix decoder](validation/ready-selector-f12-suffix-decode-8180/README.md)
now binds all 505 instructions / 3,060 bytes together with the saved prefix.
The [pre-atomic relation](validation/ready-selector-f12-pre-atomic-refinement-8180/README.md)
transfers 477 instructions / 2,909 bytes through nine HIA blocks, retaining
LOCK at 24882 as an untransferred boundary. It checks the full-u64 helper
result, the actual RDX/RAX/RCX values, the alignment invariant and invalid
return 65. ROOT checked all 38 original custody members, including the
complete 3,831,708-byte result and its original exit-zero process records.
The [six shift exclusions](validation/ready-selector-f12-six-shift-exclusion-8180/README.md)
connect actual RCX counts and phi bindings to the source ranges; they keep
the independent alignment guard and all original physical/runtime premises.
The [saved boundary join](validation/ready-selector-f12-saved-boundary-join-8180/README.md)
binds the expected stack qword, its RAX reload and the saved result/control cells
to both actual pre-atomic source routes. The
[post-CAS tail relation](validation/ready-selector-f12-post-cas-tail-8180/README.md)
covers all 27 instructions and 146 bytes of the normal 0/66 paths, with fresh
comparison flags and six finite refusal controls. Return 0 requires a normally
completing MFENCE; both returns require the explicit normal epilogue premises.
The [normal CAS/MFENCE contract](validation/ready-selector-f12-normal-primitive-contract-8180/README.md)
remains a reviewed written assumption. The
[first f12 composition observation](validation/ready-selector-f12-conditional-composition-8180/actual-01/README.md)
failed because it treated the full-u64 endpoint array as a boolean.
The [revised source](validation/ready-selector-f12-conditional-composition-8180/source-revision-02/README.md)
now checks the exact interval and u64 metadata. Its
[independent saved-schema review](validation/ready-selector-f12-conditional-composition-8180/independent-review/source-revision-02/READY.json)
checks 13 complete saved JSON inputs and 73 schema groups. The original
failure remains recorded. The [revised first composition result](validation/ready-selector-f12-conditional-composition-8180/actual-02/README.md)
returned exit zero and joins all 505 instructions / 3,060 bytes and 520 CFG
edges: 477 preinstructions, the written normal CAS event and 27 tail instructions.
Five invalid routes and two event routes with two equality cases retain every
one of the eleven original premises. The complete result, twenty inputs,
method and original process records are retained. Its
[independent actual review](validation/ready-selector-f12-conditional-composition-8180/independent-actual-review/READY.json)
is adopted after checking all 505 rows, 520 edges, complete saved boundary and
tail relations, 36 whole fixed inputs and the reviewer itself. Both earlier
reviewer schema failures remain preserved. Normal atomic/fence semantics and
all physical memory and noninterference premises remain explicit.

The [complete f11 raw decode](validation/ready-selector-f11-data-decode-8180/actual-01/README.md)
covers 334 instructions, 1,919 bytes and 344 CFG edges. Its
[first pre-atomic result](validation/ready-selector-f11-pre-atomic-refinement-8180/actual-01/README.md)
returned exit zero after transferring 306 instructions / 1,768 bytes and
retaining LOCK at 19811 as the cut. The complete 3,625,689-byte result and
all twenty archive members are retained. Its
[independent actual review](validation/ready-selector-f11-pre-atomic-saved-review-8180/actual-02/READY.json)
is adopted, binding 70 source slots, 344 complete raw edges, 316 preinstruction
edges and 59 path flag reads with all nineteen method/input afterreads.
The original reviewer's boundary-token failure is retained separately.
The [six-shift and alignment join](validation/ready-selector-f11-six-shift-alignment-8180/actual-01/README.md)
now has its first successful saved-data result: all six full count/CF/branch
relations are bound, three variable-count alternatives contradict the original
entry bounds, three constant-count alternatives use 32, and the separate
alignment UD2 is excluded through the full-address guard. All eleven original
premises remain. Its [independent actual review](validation/ready-selector-f11-six-shift-alignment-8180/independent-actual-review/actual-02/READY.json)
is adopted with all six guards, 25 saved path observations, 19 result stores and
30 exact whole-file afterreads. The first reader's mnemonic-alias failure is
preserved separately; the strict revised reader passed its own first observation.
The [f11 post-CAS tail](validation/ready-selector-f11-post-cas-tail-source-8180/actual-01/README.md)
covers 27 instructions / 146 bytes and 28 edges under the normal primitive
and return premises. Its independent saved-data review is adopted, including
the first reviewer's preserved schema failure and the revised successful review.
The [first complete CF/ZF analysis](validation/ready-selector-f11-flags-8180/actual-01/README.md)
returned exit zero with all 25 reads at 23 sites must-defined. It retains
zero/one/many shift counts and treats all six CAS flags as unconstrained.
The [independent saved-data review](validation/ready-selector-f11-flags-8180/independent-actual-review/READY.json)
is now adopted: all 334 saved state equations, 136 origins and 25 complete
consumer certificates pass, with 32 exact whole-file afterreads. All six normal-flow
premises remain. The [complete f11 composition](validation/ready-selector-f11-conditional-composition-8180/actual-02/README.md)
now has a successful first result and an adopted
[independent actual review](validation/ready-selector-f11-composition-saved-review-8180/actual-01/README.md).
The full 334-instruction / 344-edge partition, 85 ordinary write sites and
177 saved path write records agree, with 42 original and 51 independent
whole-file afterreads. The original field-schema failure and separate metadata
capture failure remain preserved. Normal atomic/fence completion and all
physical separation and noninterference premises remain explicit.

The [complete f10 raw decode](validation/ready-selector-f10-data-decode-8180/actual-01/README.md)
covers 400 instructions, 2,539 bytes and 409 CFG edges. The
[three call interfaces](validation/ready-selector-f10-call-interfaces-source-8180/actual-01/READY.json)
and their independent review bind all thirteen argument payloads and full-u64
results across 51 instructions / 327 bytes. The
[first complete conditional caller result](validation/ready-selector-f10-full-caller-refinement-source-8180/actual-01/root-observation.json)
now covers all 400 instructions, 409 edges, nine source blocks, fifteen local
path matches and seven entry routes. Its unique original session returned exit
zero, all 21 whole input/source afterreads agree, and four metadata refusal
controls pass. The thirteen premises retain opaque full-u64 callee event results,
normal callee completion and complete parent/outer-region preservation.
Its [complete original custody](validation/ready-selector-f10-full-caller-refinement-source-8180/actual-01/READY.json)
retains 27 members and all seven transport parts. The
[complete independent caller review](validation/ready-selector-f10-independent-saved-review-8180/actual-03/root-adoption.json)
is now adopted: its distinct third source revision returned exit zero, all 26
whole-file reads agree before/after/retention, all seven complete entry relations
are bound, and all thirteen original premises remain explicit. Both earlier
reader failures and their original output remain preserved.
The revised [full f10 callee composition](validation/ready-selector-f10-callee-composition-8180/actual-02/root-adoption.json)
now has its original successful observation and a complete independent saved-data
review. Seven caller routes produce **26 unreduced conditional products**, with
normal result classes 0, 65 and 66. Complete ordinary and nested-helper writes,
the full-u64 paired atomic witness, and enclosing frame preservation are joined.
The original observation reads 51 complete files before and after; the new
independent review checks all 26 cases, 51 saved receipts, 19 complete input
identities and ten raw-to-canonical JSON identity mappings. These mappings retain
the raw original bytes and distinguish them from sorted JSON fingerprints.

The [first composition failure](validation/ready-selector-f10-callee-composition-8180/actual-01/root-failure-retention.json)
remains preserved. Its five f12 invalid results were typed constants while the
old comparison expected a bare integer; the revised source corrects that single
comparison without relaxing width or type. The separate uninvoked plan-name
mismatch and the failed saved-output extraction remain in their original history.
No failed author observation was rerun.

All thirteen original caller sentences remain historical evidence. The active
caller environment uses indices 0..7, 9 and 10; the original 11/11/9 f11, f12 and
helper premises remain. Normal primitive, fence, memory and epilogue completion,
physical isolation of the complete live parent and transitive children, and
private-state noninterference remain explicit conditions. The products are not
claimed jointly feasible, and this saved relation supplies no scheduler,
interrupt, SMP or hardware qualification.

The [existing source-family inventory](validation/ready-selector-f10-callee-family-scope-8180/README.md)
matches 16 whole sources and identifies **nine relevant modules**, comprising
seven exact triples, one renamed triple and one renamed f12-only module.
Their 25 main function bodies and nine helper pairs have complete source
correspondence; all nine original objects have retained whole identities.
The [first fixed-object byte observation](validation/ready-selector-f10-callee-family-bytes-8180/actual-01/root-adoption.json)
now binds 43 private functions, 81,186 bytes, 13,369 instruction rows and 42 direct
CALLs across those nine objects. All 37 complete input pairs and four refusal
controls passed; complete originals and the compressed report archive are
retained. The [independent saved-result review](validation/ready-selector-f10-callee-family-bytes-8180/actual-01/independent-review/actual-01/READY.json)
is now adopted: all 43 private functions, 13,755 edges, 111 RET sites and 146 UD2 sites
agree with the complete original bytes and saved relations. Its 42 input-buffer pairs,
37 original author receipts and 51 historical composition receipts are bound without
replaying the original method.
The [nine public wrappers](validation/ready-selector-f10-family-public-wrapper-8180/raw-inventory-01/root-adoption.json)
have a separate complete 881-byte raw inventory. The [revision02 checker source](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-02/READY.json)
and independent review cover their public-to-private argument layout and full-u64
return relation under explicit normal-return and memory premises. The earlier uninvoked
afterread-envelope mismatch is corrected. Forty fixed source/control files have been
[fully materialized](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-02/preparation-01/materialization-01/READY.json).
The [first copy-only preparation](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-02/preparation-01/actual-01/root-adoption.json)
is adopted with 82 complete file pairs and original exit zero. The [first wrapper observation](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-02/actual-01/root-adoption.json)
failed before wrapper decoding: its checker required 133 functions in a fixed template
that has 132; the numeric expansion adds the sole `keyword` definition to reach 133.
The complete exit-1 original, 41 before/after pairs and independent diagnosis are retained.
The [distinct revision03](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-03/root-source-adoption.json)
has independent source review with strict 132/133 counts and the complete ordered
keyword expansion. Its [fresh preparation and first saved-data result](validation/ready-selector-f10-family-public-wrapper-8180/source-revision-03/actual-01/root-adoption.json)
are now adopted together with an independent result review. The sole original
checker invocation exited zero: all 41 complete input identity/stat pairs agree,
and the 948,496-byte report reconstructs exactly from three original captures.
The fixed relation covers 881 public-wrapper bytes, 940 private-entry-prefix
bytes and 53 full-width u64 arguments across nine modules. Normal private return,
callee preservation, physical separation and consistent control-flow state remain
explicit conditions. That wrapper-only result leaves complete private-f0 behavior,
unconditional external ABI, transitive stack bounds and runtime behavior open.

The [seven-body dependency inventory](validation/ready-selector-remaining-private-f0-8180/source-scope-01/root-source-adoption.json)
binds seven complete sources, 202 functions and 257 local call sites. Four exact
function-renaming groups identify shared source, while all seven complete private
entry ranges remain outside the 43 previously related functions. Old listings are
retained with their original object identities; they are not substituted for current
whole-body evidence.

The [complete dispatch_failstop local filter](validation/ready-selector-dispatch-failstop-private-f0-8180/manual-data-01/root-adoption.json)
now has independent manual relations for all 677 current private-entry bytes and
113 instruction rows. Its complete saved object and unique ordinary-data read are
retained. Given the explicit arbitrary-u64 f34 return and full caller-frame
preservation conditions, values 0, 64, 65, 66 and 69 return unchanged; every other
value reaches UD2 without an own outer-result write. Six other own-entry relations
remain pending. This filter alone does not establish child behavior, exception-handler
action, unconditional public ABI or a transitive stack bound.

The [same-object f34 child](validation/ready-selector-dispatch-failstop-private-f34-8180/manual-data-01/root-independent-adoption.json)
now has a separate complete 737-byte, 119-row conditional manual relation. ROOT's
independently handwritten table and 170 fixed relations cover all three local
return cases. Under independent normal RDMSR, f32/f33 return and full-frame
preservation conditions, it returns the original r except that r in {0,64} with
a nonzero acknowledgement result becomes 71. Its algebraic composition with f0
covers 1,414 unique bytes and 232 rows in the same saved object. The child's
temporary-result write can precede a later f0 UD2; the exception endpoint is not
a demonstrated physical stop. Lower-callee behavior, hardware success, other
objects and complete transitive stack bounds remain open.

A fresh executor has completed fixed saved-data restoration and the new scoped
analyses above. Original failures, unknown jobs and stopped execution paths
are preserved. Concrete memory mappings, physical aliasing, CET state,
CAS/IRQ/concurrency and all seventeen whole-system completion gates remain open.

The new Kbuild inventory entry point and its workflow source are now adopted.
An actual invocation consumed nine complete original ledgers, independently
rebuilt **6,285 Git tree objects** over **96,081 tracked paths**, and produced
**26 explicit architecture profiles**, 50,310 projected edges and 44,219
possible reachable-file memberships. All 79 output files, the complete
original inventory ZIP and the new output archive are retained. The UML x86 header projection adds
`arch/x86/um/Kconfig` and `arch/x86/Kconfig.cpu` to the earlier
directory-label projection. Undefined header variables stay unresolved, and
the prior 21-profile matrix is preserved. The standalone CLI passed;
execution of the newly changed workflow remains unobserved. Complete
Make/Kconfig evaluation and configuration activation remain open.
[Inventory implementation and actual evidence](validation/linux-kbuild-inventory-adoption-8180/root-adoption.json).

The four ordinary component manifests contain **30 distinct source entries**.
Twenty-nine correspond to this checkpoint's indexed scopes; the retained
pre-existing `find-bit` entry is outside that list. These two counts serve
different inventories, and neither is a Linux completion percentage.
[Exact catalog-to-scope mapping](validation/hia-rewrite-progress-8180/ordinary-catalog-scope-crosswalk.json).

The new `native_pit_epoch_elapsed_lower_timespec64` arithmetic adapter now
compiles reproducibly and imports the time-pair provider. Its source model
passed 159,610 cases, and two HIA compilations produced identical 3,056-byte
objects. Its separate ordinary C unit passed 264,120 calls and compared
35,656,200 bytes across complete backed allocations; all 22 original files and
an independent saved-run review are retained. The elapsed bound requires two successful
active reads from the same clock generation and quota.
[PIT source and contract](validation/net-pit-elapsed-timespec64-source-8180/README.md),
[original compilation](validation/net-pit-elapsed-timespec64-compile-8180/actual-01/README.md),
[original native composition](validation/net-pit-elapsed-timespec64-native-8180/actual-01/README.md).

Bit reversal passed three scalar exports with all **2,625 text bytes and 992
metadata bytes** checked against the original object. Ethernet CRC reused the
qualified CRC32 and bitrev objects without recompilation. Its saved native image
passes all **7,780 HIA text bytes, 3,296 metadata bytes and three external CALL
relocations**, including the complete write extents of fourteen dynamic
relocations. [Ethernet CRC actual evidence](validation/linux-ether-crc-native-8180/native-01/README.md).

The retained ordinary-library all validation passed an **eight-component,
fourteen-export build with sixteen HIA compiler calls**. Bitmap AND/ANDNOT,
CRC16, CRC32, LCM, rational, bitrev, GCD and integer square root reproduce their
qualified original objects. The eight objects total **45,632 object bytes,
34,657 text bytes and 4,736 metadata bytes**. This build adds zero GCC, native
or guest calls. Fourteen build-entry controls pass: seven prelaunch refusals,
four simulated failures and three selector boundaries. The five Popen test
doubles create zero real subprocesses.
[Eight-component actual build evidence](validation/hia-library-build-eight-8180/actual/README.md).

The earlier five-component, nine-export build remains preserved with its ten
original compiler calls and 34,440 object bytes. The new expanded invocation
has its own original streams and report.
[Earlier five-component evidence](validation/hia-library-build-8180/actual/README.md).

The primary ordinary-library manifest now lists **ten components** and resolves
explicit provider dependencies. Selecting `ether-crc` built `crc32`, `bitrev`
and `ether-crc` with **six actual HIA compiler calls**. All three objects match
their qualified originals: **13,712 object bytes, 7,780 text bytes, 3,296
metadata bytes, two imports and three external CALL relocations**. Its
**53-case fixture passed 12 acceptances and 41 rejections** with zero fixture
subprocesses. The later ten-component `all` invocation also passed: **20
compiler calls**, **53,048 object bytes**, **37,622 text bytes** and **7,360
metadata bytes**, covering twenty exports, two imports and three CALL
relocations. All original streams and the complete 79-file build scene are
retained.
[Dependency-aware selected build](validation/hia-library-dependencies-8180/actual/root-complete-review.json).

[Complete ten-component actual build](validation/hia-library-all-ten-8180/actual/README.md).

The separate scalar inventory selected through `HIA_LIBRARY_MANIFEST` now
contains **generic-qualified, bit-scan, reciprocal, swab, int-pow and
ready-bit-scan**. The
generic entry passed 20 fixture cases (11 acceptances, nine rejections) and two
compiler calls. The selected bit-scan/reciprocal invocation passed 12 cases
(eight acceptances, four rejections) and four compiler calls, reproducing
6,744 object bytes, 3,429 text bytes and 1,664 metadata bytes.

The later selected **swab/int-pow** invocation passed another **12 cases**
(eight acceptances, four rejections) and **four compiler calls**. Its two
objects reproduce **4,968 object bytes, 2,448 text bytes and 1,024 metadata
bytes**, with three exports and no imports or relocations. The complete
63-member archive contains 42 original task files, seven audit files and
fourteen directories. These selected invocations add no native or guest runs;
the later complete six-entry `all` invocation passed twelve HIA compiler calls.
All six double outputs match the catalog: 19,072 object bytes, 10,611 text
bytes and 3,712 metadata bytes. The new ready entry resolves its `bit-scan`
provider exactly once. All 53 original files are retained. This object build
adds no runtime calls; ready's native composition is recorded separately above.
[Complete six-component build](validation/hia-scalar-library-six-8180/actual-01/README.md).
[Ready catalog adoption](validation/x86-ready-bit-scan-library-adoption-8180/README.md).
[Generic build](validation/hia-scalar-library-build-8180/actual/READY.json),
[bit-scan/reciprocal build](validation/hia-scalar-library-three-8180/actual/README.md),
[SWAB/integer-power build](validation/hia-scalar-library-five-8180/README.md).

A third ordinary-library inventory now covers **ten bitmap/time components**,
including `ns-time-pair` and its PIT elapsed-time consumer. The first complete
ten-component invocation passed **20 HIA compiler calls**. Both full outputs
for every component match the catalog: **57,040 object bytes, 36,961 text bytes,
11,200 metadata bytes, 31 exports, three imports and three external CALL
relocations**. All 81 original files (2,056,629 bytes) are retained. The earlier
eight-component build and nine-entry catalog checks remain separately recorded.
[Complete ten-component build](validation/hia-bitmap-time-library-ten-8180/actual-01/README.md),
[PIT catalog adoption](validation/net-pit-elapsed-timespec64-catalog-8180/README.md).

A fourth ordinary-library inventory now contains **four qualified hash
components**: checked word-array jhash2, fixed-word jhash, generic checked
integer hash and checked byte jhash. Its first complete invocation passed
**eight HIA compiler calls**, producing **24,584 object bytes, 18,659 text bytes,
2,688 metadata bytes and eight exports**, with no external import or relocation.
All 40 original files (1,840,468 bytes) are retained. The two original catalog
entries are unchanged; the added entries use the verified original native CI
object, text and metadata identities.
[Complete four-component hash build](validation/hia-hash-library-four-8180/actual-01/README.md).

The four inventories remain separate selections. Their union and the
qualified-component table count different scopes. These ordinary builds
provide object reproducibility; each native qualification and kernel caller
still requires its own evidence.
[Build selection and contracts](docs/build.md).

The three additional scalar components have passing native results:
**47,950 generic multiply-add-divide returns**, **699,840 bit-scan returns**,
and **284,263 reciprocal construction/division returns**. All linked HIA text
and metadata match the compiled objects. Generic arithmetic implements the
pinned Linux generic C saturating contract for a nonzero divisor. Bit-scan zero
cases return zero. Reciprocal division uses a canonical packed HIA descriptor
and passed another **543,188 quotient-interval checks**.
[Generic native evidence](validation/linux-generic-mul-add-div-source-8180/actual-native/READY.json),
[bit-scan native evidence](validation/linux-bit-scan-source-8180/actual-native/READY.json),
[reciprocal native evidence](validation/linux-reciprocal-native-8180/actual/READY.json).

The checked **jhash2** adapter completed its original two HIA compilations
and one GCC/native pair. Across **2,520 vectors**, all **37,680 complete u64
returns** matched the frozen expectations. The 37,632 legally backed calls
and 48 no-backing FFI probes retain separate scopes. All **7,073 linked text
bytes and 352 metadata bytes** match the original object, and the complete
23-member native delta is retained.
[jhash2 native and linked-byte evidence](validation/linux-jhash2-checked-source-8180/actual-native/complete-scene-README.md).

The three **fixed-word jhash** exports completed their two original HIA
compilations and one GCC/native pair. Across **18,944 vectors**, all **56,832
complete machine returns** matched the Linux fixed-word reference, Linux
`jhash2` and the independent bit-level oracle. The observed fingerprint is
`de309fa4c364322c`. All **2,554 linked HIA text bytes and 992 metadata bytes**
match the original 4,400-byte object. The original report, terminal, complete
native binary and complete 286-byte stdout are retained in Git. The local
112-member scene archive was sealed, but its complete bytes and companion
files were not transferred before the original executor went offline; that
transfer gap remains explicit.
[Fixed-word actual native report](validation/linux-jhash-words-source-8180/actual-native/report.json),
[complete linked-byte review](validation/linux-jhash-words-source-8180/actual-native/root-linked-byte-review.json),
[scene transfer status](validation/linux-jhash-words-source-8180/actual-native/scene-transfer-status.json).

The **integer hash** and **checked byte jhash** original CI jobs in run
50430077468 completed their two HIA compilations and one GCC/native pair each.
Their complete original reports, logs, native binaries, objects and ZIPs have
now been independently checked. Integer hash produced **479,625 complete
returns**, including 476,728 Linux-defined and 2,897 adapter-invalid results;
its fingerprint is `5436f0118631dc59`. Byte jhash produced **60,360 returns**
over 4,032 vectors, comprising **60,312 legally backed returns and 48 separate
raw FFI observations**; its fingerprint is `299bdae3f639413c`.
The complete saved linked text and ABI match both original objects, and the
entire stdout streams equal their frozen expectations. The two original ZIPs
contain **179 files and 22,822,866 uncompressed bytes**; all members and the
three log-transferred files per job match byte for byte. These finite results
add both components to the qualified table. Their earlier preflight failures
and the boundaries of the checked-view contract remain preserved.
[Original CI results and complete artifacts](validation/hia-hash-libexec-ci-8180/actual-01/README.md),
[Integer hash ABI](compatibility/linux-hash-integer-abi.json),
[checked byte jhash ABI](compatibility/linux-jhash-checked-abi.json).

The **SWAB** and **integer-power** entries reuse their retained original
native and fixed-bit-vector results. Current source and complete saved bytes
were independently rebound without rerunning the old campaigns.
[Retained qualifications](validation/linux-swab-pow-qualification-supplement-8180/qualification-index.json).

The separate sw-hweight selected build remains preserved with two compiler
calls and its 4,720-byte object. The old nine-revision fourteen-case fixture
and single all-nine invocation remain unexecuted historical checkpoints.
[Selected hweight evidence](validation/hia-library-hweight-8180/actual/root-result-review.json).

The expanded **GCD** fixture passed all 122,294 pairs and 244,588 returns;
its complete 2,803 linked text bytes and 352 metadata bytes match the original
object. The old 37-member compile-scene archive was not completed before the
executor reset and remains a permanent historical gap. Saved original reports
and object bytes remain retained; the complete new 12-member native delta
does not recreate the lost scene. Native validation has completed and does not
wait for that unavailable archive.
[GCD actual native evidence](validation/linux-gcd-native-8180/report.json).

The expanded **integer-square-root** fixture passed 524,477 returns,
1,048,954 interval checks and 393,215 square-neighbor checks. All 1,766 linked
text bytes and 352 metadata bytes match the original object. Its 40-file
compile archive and separate 22-file native delta are retained. The earlier
unknown preflight dispatch remains historical and was not replayed.
[Integer-square-root actual evidence](validation/linux-int-sqrt-native-source-8180/actual-native/summary.json).

**Software hweight** reuses successful run 50141089579: 14 UNSAT fixed
bit-vector checks, four SAT controls and 1,945,808 finite LP64 native calls.
The new index binds 13 unchanged source files and independently recomputes
checksum 9ddbe7f64e74b026. This reconciliation adds no compiler, solver, GCC
or native execution. The earlier P64 UNKNOWN failure remains preserved.
[Current hweight result index](compatibility/linux-sw-hweight-observed-validation.json).

After the original shared workspace disappeared, **49 saved qualification files
(9,995,714 bytes)** were recovered as exact new data copies. All 77 source
archive members were checked. Subsequent bit-scan, reciprocal and selected
scalar builds used current checks of those recovered inputs. The missing
original scene, prior data-sealing failures and unknown operations remain
recorded. [Recovery evidence](validation/qualification-data-recovery-new-scene-8180/recovery-report.json).

The completed original model-data run preserves 2,182 cases and its
78,769,183-byte wire digest. All ten saved result files and the original ZIP
are retained; the wire body was not originally saved. The original provider
artifact now supplies all 31 provider payloads, closing their custody gap.
The separate original wait4 tool-resolution run failed before any subject
attempt because its fixed GCC13 cc1 path was absent. Its complete report,
all eleven scene files and original ZIP preserve that failure.
[Model original evidence](validation/ordinary32-model-data-ci-8180/original-attempt-1/README.md),
[model ZIP custody](validation/ordinary32-model-data-ci-8180/original-attempt-1/artifact-custody/README.md),
[provider ZIP custody](validation/ordinary32-provider-data-ci-8180/actual/zip-custody-01/README.md),
[wait4 original failure](validation/hia-wait4-nochild-tool-resolution-ci-8180/original-preflight-failure/README.md).

Remaining work includes kernel caller adoption, evaluated Kconfig and
configuration activation, final generated aliases/dispatch, architecture ABI
layouts, generated UAPI semantics and resolved driver/config/hardware IDs.
The architecture, driver, filesystem, networking, concurrency and workload
obligations remain open. All seventeen whole-system gates retain their existing
states; component results do not supply a whole-rewrite completion percentage.

The rational fixture's original failed run remains preserved. Its correction
retains every input tuple and the original HIA object, while distinguishing
positive-bound approximation from Linux's zero-bound behavior. CRC32's complete
linked text and typed metadata match its original compiled object.

OR/XOR also passed an [independent source and fixture review](validation/linux-bitmap-logic-inplace-words-native-8180/independent-review/source-peer-review.md).
The time predicates match both the fixed Linux macro bodies and an independent
ordered-difference oracle. Generic forms use LP64; modular chronological ordering
requires a distance and observation gap strictly below half a cycle. Existing
nonwrapping timers and rollback checks retain their contracts.
[Caller adoption review](docs/scheduler-timer-time-predicate-adoption.md).

The named PMM consumer passed two identical HIA compiles and exact typed binding.
All five fixed offline links now have passing saved-image byte checks: four
previously unstarted linker commands completed once each, and the first original
hw image was reused. Independent review checked all **2,492 relocation equations**,
55 fixed input roles, complete metadata and the original 66 / recovery 92-file
inventories. The first observer failure and all its 105 archive members remain
preserved. These linked images have not acquired guest, IRQ, SMP or runtime
acceptance from the offline result.
[Actual links and complete originals](validation/pmm-bitmap-weight-offline-link-recovery-8180/README.md).

The all-architecture syscall source inventory now retains **252 paths / 228
blobs, 32 tables, 14,053 original table rows and 34 declared source profiles**.
Their 13,453 effective rows include inherited common rows. A separate data
oracle passed 46 controls; three divergent perf mirrors remain explicit.
These counts describe source records and do not change syscall implementation
statuses. The existing 96,081 tracked leaves, 6,285 tree positions and 1,938
hashed Kconfig sources were reused.
[Full table sources and numbering profiles](validation/linux-all-architecture-syscall-source-inventory-8180/README.md).

Evaluated configuration activation, final generated aliases/dispatch, ABI
layouts and behavior, generated UAPI semantics and resolved driver IDs remain
open. The machine-readable blocker ledger records the platform-stopped work
without crediting unverified execution.

## Current boot image: successful 101-object build

[Run 50274393089](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50274393089)
completed successfully at source `4939a0371fe7395458fe2385d8fee8f73277adbd`.
All twelve original commands passed, including assembly, ELF64 linking and
ELF32 conversion. The complete 21,209,048-byte official artifact is preserved
as 27 parts and matches GitHub's SHA-256.
[Original build and custody](validation/vm-account-boot101-ci-50274393089/README.md).

The independent saved-byte review passes all **175 original files**,
**100 HIA objects plus one assembly object**, **112 exports**, **96 imports**,
**136 external CALL relocations**, and **611 physical symbols**. Complete
linked text, metadata and runtime bindings are checked. The exact HIGH_ALIAS
ELF64/ELF32 rule and pinned paging ABI are active; both earlier failed builds
remain preserved.
[Complete saved review](validation/vm-account-boot101-ci-50274393089/independent-saved-review.json).

The formal saved-caller analysis now passes after a narrow repair to load
six original ordinary-return constants. It reuses the first attempt's complete
36,419,364-byte objdump stream and 2,687,938-byte suffix. The first failed
attempt remains preserved; no objdump, compiler, linker or guest was rerun.
The complete 2,592,112-byte result retains all three original proofs and the
ordinary-return byte and stack checks.
[Actual passing analysis](validation/vm-account-formal-callers-50274393089/analysis-recovery-02/result-summary.json).

| Synchronous path | Maximum stack | Required by original policy | Capacity |
| --- | ---: | ---: | ---: |
| Boot | 20,320 B | 65,056 B | 65,536 B |
| First IST1 fault | 2,784 B | 12,448 B | 16,384 B |
| Syscall terminal and ordinary return | 48,816 B | 150,544 B | 262,144 B |

The original policy requires `3 * maximum + 4096` bytes. Boot retains a
480-byte margin. The callback return and capture restore consume at most
224 B and 168 B respectively; the fixed IRET frame ends with zero kernel
stack debt. These are conditional synchronous bounds in the admitted image;
CPU entry conditions, live memory and asynchronous paths retain their
separate obligations.

The earlier [99-object component run 50244912714](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50244912714)
passed all thirteen stack roots at source
`45f0e074aa1dee084bd1e5f167e2114656f341dc`. The tightest root requires
65,152 of 65,536 bytes under the unchanged `3 * incoming + 4096` policy.
[Component stack qualification](docs/vfs-eight-component-stack-qualification.md).

Interrupt/NMI paths, live guest runtime acceptance and full Linux acceptance
remain **HOLD**.

## PMM bitmap consumer: original native qualification

The new HIA consumer reuses the packed find-bit provider and passed **3,648
native entries** across 608 cases and three guarded layouts. Both source
versions compiled twice to identical objects; the four-object typed and
physical link passed before execution. See [the complete PMM result](docs/pmm-bitmap-find-bit.md)
for exact objects, contracts and retained original evidence. Active PMM/COW
integration and hardware qualification remain separate requirements.

## New bitmap primitives and reproducible PMM target

The dedicated `test-pmm-bitmap-find-bit` Make target has now passed an actual
clean run: all four HIA objects compiled twice, the typed and physical link
passed, and the original guarded fixture passed **3,648 entries**. The complete
100-file output archive is retained. [Build target and evidence](docs/pmm-bitmap-find-bit-build.md).

The HIA `_find_last_bit` / `find_last_bit` implementation passed **1,844 native
entries** at O0 and O2, including every tail width, three guarded placements
and zero-size inaccessible pointers. Independent review covers all 54 archived
files, both compiler outputs, both linked images and complete output streams.
[Implementation and evidence](docs/linux-find-last-bit.md).

The HIA `__bitmap_weight` provider and `bitmap_weight` wrapper passed
**8,488 native entries** in one original campaign. Each complete HIA object
matches both original-compiler outputs; two exports, one import and one
external CALL resolve with all 1,024 metadata bytes and complete linked texts
checked. All 32 metadata negative controls are rejected. The 113 original
archive members and complete 340,908-byte native transcript are retained.
[Native implementation and evidence](docs/linux-bitmap-weight-native.md).
The scope is the stable borrowed readbuf/u32 API; raw Linux C ABI and active
kernel call sites still require integration.

The HIA `bitmap_weight_and` / `bitmap_weight_andnot` generic and public
routes now pass **20,176 returning native entries and 32 expected checked
traps**. Two original compiler calls produce the same 9,000-byte object;
all four exports preserve their exact u32 generic and u64 public results.
The complete 1,312 metadata bytes and 6,811 linked text bytes match, all 57
metadata rejection controls pass, and the complete 347,552-byte output equals
the independent fixture oracle. All 98 original files are retained with a
separate complete archive, ELF and transcript review.
[Pair implementation and actual evidence](validation/linux-bitmap-weight-pair-native-8180/README.md).

The exact-byte packed weight adapter and PMM integrity consumer now pass a
six-object native campaign with **12,136 returned entries**: 3,648 PMM checks
and 8,488 packed/provider checks. Six original objects are reused; 12 exports,
six imports and seven external CALL relocations bind exactly. All 5,952
metadata bytes and complete linked text are checked, with 57 rejected metadata
controls. The 92 original files and exact 148,646-byte transcript are retained.
The consumer checks the reserved prefix, counts used pages from bitmap
populations and preserves original error precedence.
[Complete PMM weight campaign](validation/pmm-bitmap-weight-native-8180/README.md).

The `prepare-pmm-bitmap-weight` Make target has passed an actual 34-input
preparation. Its paired native target invokes the frozen observer. The wrapper
now closes its owned descendant processes before accepting results. Four
controlled cases pass: normal completion, timeout, budget refusal and a
nominally successful parent that leaves a separate-session child. The latter
three confirm actual child termination and reaping. The original native
campaign was not repeated for these process-supervision checks.
[Cleanup implementation and complete results](validation/pmm-weight-build-entry-cleanup-8180/README.md).
[Build entry and preparation](docs/pmm-bitmap-weight-build-entry.md).

Six HIA bitmap predicate exports (`equal`, `intersects`, `subset`, each
generic and public) pass **30,282 returns and 48 expected SIGILL checks**.
Two original compiler calls produce the same 12,184-byte object. Six exports,
all 1,952 metadata bytes and complete linked text are checked; all 85 metadata
rejection controls pass. The complete 370,569-byte transcript matches the
independent oracle across 1,680 cases and three guarded layouts. Zero-length
inputs avoid reads, while decisive first-word cases return without loading
unused suffix bytes, including the maximum u32 length.
[Predicate implementation and actual run](validation/linux-bitmap-predicates-native-8180/README.md).

Active PMM/COW integration, raw Linux C ABI integration and whole-system
qualification remain open.

## VM accounting: compiled objects and integration checks

The current HIA VM coordinator and SSA-corrected accounting adapter both pass
two original-e8f compilations. Their respective objects contain **205,896** and
**24,776 bytes**; each pair of complete compiler outputs is identical, and all
four calls exit successfully with empty error streams. Independent inspection
checks the complete original archives, ELF sections, symbol tables, metadata and
external CALL relocations. [The VM review](validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/independent-object-review.json)
and [the adapter review](validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json)
record these results. The earlier duplicate-SSA refusal and its original empty
streams remain preserved with the two-token correction.

The adapter stages a mapped-page projection in private scratch and admits commit
after the original global epoch advances. It checks the ready bit, both epochs,
the official extension header, old counters and proposed counters before writing
official state. Successful commit consumes the ready bit. The outer
HKVMC002/HKVMR002 version remains 2; the separate HKMMAC03 accounting extension
starts with eight pages, including both fixed copy pages. PROT_NONE pages remain
owned mapped pages.

[The reviewed 99-object linker](docs/disk-init-vm-stat-account-linked-graph.md)
retains 97 original objects, replaces the VM coordinator and adds the accounting
adapter. [The input restorer](docs/disk-init-vm-stat-account-linked-input-restoration.md)
preserves the complete 113-file parent graph and both 18-file original compiler
packets. [The 13-root stack driver](docs/vm-stat-account-thirteen-root-acceptance.md)
preserves the original Analyzer and 65,536-byte boot-stack limit. The
[ordinary native harness and controller](compatibility/shared-vm-account-native-contract.json)
capture complete before/after buffers under three protected memory placements
and compare them with an independent mapping-set model. Linux publication events
in that component test are simulated inputs. All four integration programs are
complete source with reviewed interfaces. The ordinary native CI is now activated
with the two original object identities and the independent source review. It
runs one C build/link and one native harness process; its 26 inputs, 79 raw
archive members and complete three-placement binary captures share the original
resource limits. [The CI source review](validation/shared-vm-account-native-ci-source-8180/root-source-review.json)
checks the unchanged original supervision and complete source/workflow relations.
The 99-object graph and restorer now bind both actual original-e8f compilation
packets; their [independent binding review](validation/disk-init-vm-stat-account-linked-bound-8180/independent-review.json)
retains the original function bodies. The [99-object link CI](docs/disk-init-vm-stat-account-linked-ci.md)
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
budget correction now passes [independent source review](validation/vm-stat-account-new99-inspector-ci-source-8180/independent-source-review.json):
only one budget function changes, and the original process code and limits remain
unchanged. New Inspector and 13-root stack results remain pending. The original link
child success and parent export failure are recorded separately. The finite
ordinary native result is qualified below.

The [new99 whole-byte image reader](docs/disk-init-vm-stat-account-linked-image-byte-review.md)
and [13-root stack collector](docs/vm-stat-account-thirteen-stack-ci-source.md)
now pass independent source review and local syntax checks. Their complete
original-source inverses and unchanged limits are retained. The actual image
reader passes with every function unchanged and only its two raw identities
bound; its saved-data process exits successfully in 4.075 seconds. The stack plan
uses one 172-file raw input set and five direct archive groups; its 271 physical
roles remain subject to actual measurement. All future execution bindings stay
unbound. [The original failed link CI](validation/vm-stat-account-linked99-ci-50187173430/original-export-failure.json)
and [complete ZIP custody](validation/vm-stat-account-linked99-ci-50187173430/complete-zip-custody.json)
are preserved without repeating either original HIA compilation or the linker.

The [complete original packet](validation/vm-stat-account-linked99-ci-50187173430/complete-packet-custody.json)
contains 18 nested archive occurrences and 53 outer members, all checked in full.
Its original 13,329,486-byte gzip is retained as 13 complete Git transport parts.
The 356 duplicate packing files total 40,336,190 bytes. The original parent CI
failure remains separate from the successful linked-image review; the archived
pre-export parent receipt does not turn that failed run into a successful run.
[The actual whole-image review](validation/vm-stat-account-linked99-ci-50187173430/independent-image-review.json)
and [root completion record](validation/vm-stat-account-linked99-ci-50187173430/root-completion-review.json)
bind all original files without running their machine code.

The previously successful power module's [complete original archive](validation/completed-ci-observation-8180/pow/root-complete-archive-review.json)
is now independently recovered and checked: nine archive nodes preserve 213
logical files and 34,419,386 logical bytes. All eleven original gzip transport
parts, the complete recovery job log and its original marker JSON are retained.
This saved-byte check invokes no compiler, solver or native subject.

The byte-swap module's [complete original archive](validation/completed-ci-observation-8180/swab/root-complete-archive-review.json)
also passes independent saved-byte review: nine archive nodes, 251 logical files
and 35,158,986 logical bytes are preserved through all eleven original transport
parts. Complete sqrt, gcd, pow and swab archives are now retained. The native
component CI and complete independent saved-byte numerical review have succeeded. Its [independent reader](docs/shared-vm-account-native-independent-saved-review.md)
has reviewed source, including the corrected decompression-helper interface.
The [single-case graph archive recovery](docs/vm-stat-account-linked99-archive-recovery.md)
is prepared with actual artifact identities unbound. Neither source-only package
supplies a new runtime or whole-kernel result.

The native component now has [complete independent saved-byte qualification](validation/shared-vm-account-native-ci-50186489685/independent-saved-byte-review.json):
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

The [memory admission integration guide](docs/linux-memory-admission-components.md)
connects the latest HIA components and evidence to the remaining process/MM
ownership and active-runtime requirements.

## Current runtime qualification and component scope

### Shared-VM and initial-task component progress

Six original CI jobs have now completed successfully: SWAB, per-CPU native composition, the original five-root stack check, and sqrt/gcd/pow. The complete original logs and reports are retained under [completed CI observation](validation/completed-ci-observation-8180/root-saved-results-review.json). Independent BigInt arithmetic checks covered all **10,361 HIA result rows and 27,084 C comparisons** across the four scalar/SWAB suites. GCD retained all **14 UNSAT and 5 SAT** queries, including `terminal_factor_divides`; its original CLI run took **50.275336 s** under the unchanged **600 s / 1 GiB** limits. The earlier local SIGKILL remains preserved; the segmented observer and exhaustive alternative are not selected. The per-CPU **69-member original archive** was completely hash-checked and its fixture, full native stream and checked records match the already independently reviewed local results. The other complete saved archives are being recovered without test reruns. These component results leave new VM accounting, thirteen-root stack qualification and full Linux acceptance open.

The original SWAB HIA compilation is now retained as all **50 original files**: two unchanged original58c calls produced the same **2,896-byte ELF**, with two exports, **1,460 text bytes**, **672 metadata bytes** and no external relocations. ROOT independently checked the complete object structure, metadata prediction and all publication/inventory bindings. The separately passed local original SMT remains **7 UNSAT / 4 SAT**. The exact reviewed SWAB CI entry/workflow aliases are now enabled; local native execution and the new fixed-environment CI result remain pending. GCD's original SIGKILL remains recorded; its reviewed same-context observer preserves every byte of all **19 queries** in **20 original-pop/exit segments** and retains the original resource limits. See [SWAB original results](validation/linux-swab-local-original-compile-8180/root-saved-data-review.json), [SWAB CI activation](validation/linux-swab-integrated-ci-source-8180/root-activation-review.json), and [GCD observation source](validation/linux-gcd-original-smt-pop-recovery-8180/root-source-review.json).

**Actual native and solver checkpoint.** The corrected per-CPU C caller harness now passes against the four unchanged original HIA objects: 14,784 fixture records, 15,231 target entries, and 15,744 independently checked rows. All 345 compositions were verified, including 135 raw-SUM-to-exact slow paths and 210 fast paths without SUM or exact calls. All 168 caller borrow refusals have zero target entries. The two failed preparation/build attempts, the system-header macro collision, and the exact seventeen identifier replacements remain in the complete three-archive record. The independent saved-data review also confirms each entire original HIA text section in the retained native executable.

The original sqrt, gcd, and pow objects were each compiled twice with the fixed original58c compiler. Three native campaigns passed 6,805 HIA numerical rows against 9,304 original Linux C values and nine explicit wrong-result controls. The complete 511-file, 34,717,073-byte original record is retained in an 11,187,618-byte gzip; a separate reviewer checked every member, input, native row, and linked HIA text section.

Original local Z3 C API observations now pass sqrt (37 UNSAT/5 SAT), pow (10/5), and SWAB (7/4). The original GCD solver child received SIGKILL after50.8079 seconds, before its600-second timeout; that failed observation and unchanged input remain retained while its cause is investigated. The per-CPU fixed-environment once-CI workflow is activated from the reviewed byte-identical templates. Local execution and GitHub CI results remain separate. These are finite component and local-obligation results; live CPU synchronization, ILP32 and full kernel acceptance remain open.

See `validation/linux-percpu-views-native-local-8180/independent-review.json`, `validation/linux-scalar-math-local-native-independent-review-8180/independent-review.json`, and `validation/linux-numeric-local-z3-capi-8180/`.

**SWAB scalar source checkpoint.** Added the HIA `__swab32(u32)` and `__swab64(u64)` byte-reversal functions with fixed Linux source mapping, complete ABI metadata, an integer/bitvector proof, and eleven SMT queries. Independent reviews cover the source, unchanged original-compiler observation path, and the finite native comparison against five original C routes. The bound observer changes exactly one qualification SHA; its whole inverse restores the original observer and all sixteen definitions remain unchanged. All forty prospective input bindings are exact. This checkpoint records source review; actual compilation, solver output, and native execution are tracked separately. See `docs/linux-swab.md`, `docs/linux-swab-native-validation.md`, and `validation/linux-swab-compile-bound-8180/independent-review.json`.

**All five original98 component stack roots now have actual local results.** One unchanged Analyzer invocation, followed by independent saved-data review, gives the largest required capacity as **64,576 bytes**, fitting the unchanged **65,536-byte** boot component budget with **960 bytes** remaining. All 126 original inputs, 389,580 decoded instruction records and the complete output bytes are retained; the Inspector's complete original gzip is now also stored directly in Git. This is the measured local Python 3.12.16 result; the separate GitHub run remains pending. External caller debt, interrupts and whole-runtime acceptance remain open. See the [complete result review](validation/combined-outline-original98-stack-local-8180/root-result-review.json). The independently reviewed [per-CPU native caller tests](docs/linux-percpu-views-native.md) now cover all eight existing object exports and the conditional READ/COMPARE/raw-SUM path; their actual native result remains separate.

**The scalar math matrix is now enabled for actual validation.** The independently reviewed `sqrt`, `gcd` and `pow` sources use three separate jobs, each with its unchanged SMT queries, two original58c compilations, canonical object checks and finite LP64 native comparisons. ROOT checked all 147 exact source bindings against this commit, complete source/workflow inverse relations and syntax. The fixed 128 MiB result budget, complete failure outputs and full artifact retention remain enforced. This source activation does not record an unobserved solver, compiler or native result. See the [ROOT source review](validation/linux-scalar-math-integrated-ci-source-8180/root-source-review.json) and [validation contract](docs/linux-scalar-math-integrated-validation.md).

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

COMPARE now has a separately reviewed arithmetic validation workflow. The unchanged conditional all-input proof and original Linux `abs` fixture are checked by two solvers and GCC14/Clang19 at O0/O2: each solver must return 13 named UNSAT obligations and four SAT controls, and each finite C run must preserve all 18 diagnostic rows. The active workflow measures actual tool/dependency hashes before and after its 18 direct processes and preserves complete source, streams, intermediates and outputs. Activation does not assert an observed solver or native result. See [the proof](docs/linux-percpu-counter-compare-conditional-arithmetic.md), [method](docs/linux-percpu-counter-compare-arithmetic-ci.md), and [complete root source review](validation/linux-percpu-counter-compare-arithmetic-ci-source-8180/root-source-review.json).

The original READ, ADD and SUM ordinary HIA objects now have complete selected byte delivery and independent canonical ELF readback. Existing run `50114185636` recovered the earlier successful compiler artifacts without a new compiler call. The complete 74/87/89-member original objects archives (250 members, 20,471,786 payload bytes), both exact stdout streams and empty stderr streams were checked. Object sizes are 5,000 / 8,112 / 6,704 bytes; each has two exports, 672 complete ABI metadata bytes, effects14/contract1 and zero external relocation records. See [the complete review](validation/existing-percpu-objects-recovery-50114185636/root-independent-object-review.json). Live capture/locking/IRQ integration, native behavioral testing and the unselected original ZIP member/other-archive checks remain separate obligations.

Four Linux software hweight functions now have HIA scalar implementations with the original exported names: `__sw_hweight8`, `__sw_hweight16`, `__sw_hweight32`, and `__sw_hweight64`. The fixed x86_64 LP64 ABI, all-input unsigned arithmetic derivation, 18 frozen SMT counterexample/control queries and all 1,312 predicted metadata bytes have independent source reviews. The original two-call 58c compiler observer is bound to the actual source review; its 43-file toolchain, 120-second call bounds and existing graph effect gate are unchanged. Original compilation, solver results and native C ABI tests remain pending. See [the implementation](src/linux_sw_hweight.hepta.in), [proof](docs/linux-sw-hweight-proof.md), [ABI](compatibility/linux-sw-hweight-abi.json), and [bound observer review](validation/linux-sw-hweight-compile-bound-8180/independent-review.json).

**COMPARE's observed pre-child source-interface failure is corrected and reactivated.** Original run50107915428/job154496815514 at047a failed with `KeyError: bytes` because its saved-review workflow field described behavior, while the complete workflow identity was in the original source-readback list. The actual traceback and unchanged code place failure before output creation, the restorer and the compiler observer: original compiler starts were0 and the official artifact count was0. All four original API/log files and a root failure observation are retained. Revised collector `a46110a` requires the saved catalog identity and exactly one complete workflow identity row; its25 other definitions and all original child/tool/ABI/limit gates are unchanged. Independent review `f6ef4bb` checked211 original JSON references,155 aligned field/value checks and29 original downstream scope fields. Workflow `55998c7` also retains hidden input snapshots in the full artifact. The88 source paths now total20,792,199 bytes;249 known files total41,878,306 bytes, with all17 output identities still unobserved. This corrective push activates the reviewed pair for the still-unobserved original two-call compilation. Prior failure remains failure; the fresh compile/object result remains pending. Original98 inspector50114185774 and the3-case existing-object recovery50114185636 are already activated separately. Full Linux acceptance remains **HOLD**.

**Original98 disassembly and existing per-CPU object recovery are activated for one reviewed CI attempt.** The exact unchanged inspector `e60564` now has an independently reviewed collector/workflow (`fc44421` / `1dd3fb1`) and the original396,336-byte `96afb` objdump in Git. Its next run must match the pinned Debian environment, invoke that original tool once under60seconds, and retain every byte of all8 inspector outputs within the existing96-file/64MiB/128MiB/24MiB limits. Root independently checked all18 runtime source files (4,334,757 bytes), both complete binary inputs, the full source inverses and the56/58-file archive/physical layout. Actual inspection and subsequent65,536-byte stack qualification remain pending. A separate reviewed3-case data-only workflow (`ed345ed` / `a0c701f`) reads the already successful READ50072152146, ADD50066430049 and SUM50094561070 artifacts. Each case checks its complete original ZIP size/SHA, all74/87/89 original objects-archive members, both original compiler stdout streams and the original source/ABI; it invokes no compiler, linker or model. All3 cases have independent13-source/28-packet/31-physical-file budgets and bounded complete exports. The old ADD timeout and unknown launches remain recorded. See [inspector CI](docs/combined-outline-original98-inspector-ci.md) and [existing object recovery](docs/existing-percpu-objects-data-recovery.md). COMPARE run50107915428 remains queued at the last official API read; no new result is inferred from activation. Full Linux acceptance remains **HOLD**.

The COMPARE original two-call compiler CI is now independently and root reviewed and activated from exact source `1bfefd79c0a27b2824ed9f048520ad9ef9349a52` and workflow `558aca8dee70517842b04e030f44805540932771`. Root review `c91b9779b9ec37d238225712b76316740020dc5f` and independent review `8732de417e1ba78f889399ba1ebba29500b308c2` cover all 88 source inputs, the complete 266-file conditional layout and the corrected output directory. The original two compiler calls keep their 120-second limit. Successful logs additionally retain the actual object and both original compiler streams under the unchanged aggregate cap; the complete artifact remains required. Actual CI status, object bytes and ELF qualification are still pending at activation.

The original inspector tool is now directly recovered from Git and identified from its complete ELF bytes as Debian `binutils 2.44-3` (396,336 bytes; SHA-256 `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`). Root independently reproduced its dependency and GNU build-id metadata. ADD ZIP recovery retains four actual successful one-MiB segment receipts, yielding 47,185,920 verified-prefix-plus-reported-segment bytes; the next launch remains unknown and the whole ZIP remains unassembled. A data-only GitHub-runner recovery path is being prepared for the existing successful READ/ADD/SUM artifacts. The COMPARE CI review also caught and corrected a mismatched workflow output directory before activation; the revised source now includes bounded exports of the actual object and both compiler streams for prompt byte-level validation.

The original 98-object `objdump` observer is now bound to the fully reviewed current image, graph receipt, independent image review and two replacement objects. Six exact text changes preserve all four original definitions and the complete 8,285-byte definition suffix, including the original tool path, tool hash, 60-second process bound and failure handling. Root source review is `fa3fce0f87e793d0f4a38ae9bfd078ff8075c120`. The archived 396,336-byte original tool has been recovered to a non-executable Git asset for binary readback. Its next isolated runtime dependencies and the actual current-image observation remain pending; the original stack Analyzer has not yet produced a current-image result and the boot-stack limit remains 65,536 bytes.

The COMPARE original compiler observer now has complete independent and root binding review: the single qualification-literal replacement preserves all 16 definitions, all 43 fixed input roles were read in full, and all 31 selected original model/saved-review files (4,230,178 bytes) match their raw bytes. The frozen bound source is `b9bcbdd587fa7c3173cb33fd37628b9264390ea3`, with independent review `19d5ccb9714d3bd37e4bb53cc205875229905446` and root review `bb31258d1a72f9e39fe9ffe0e829e4b45d0979d3`. Its separate compiler CI remains under source review; no new compiler result is claimed here. The previously qualified 98-object graph image also passes direct whole-binary Git readback at commit `1dfa45be5b52a214faa5920f47d31a90d63c5d81` (2,583,256 bytes, SHA-256 `9ffcb0e4cfac5411724bf8b1d44b92915798340550d182a6264526ae7e0850df`). Actual current-image stack measurement and live Linux integration remain open.

The actual original 98-object analysis image has now passed independent and root complete-byte review: 113 current graph files plus two retired input objects resolve all 111 original input roles. All 98 ELF objects, 109 exports, 93 typed imports and 130 CALL relocations match, including every text byte, alignment gap and all four ABI metadata concatenations. The exact 2,583,256-byte image and three original graph gzip transports are retained. The successful ZIP/inner recovery and earlier failed root-prefix attempt remain separately recorded. The next step is the original objdump observation and stack analysis of this exact image; the 65,536-byte boot-stack gate and full Linux HOLD remain in effect.

SUM original-compiler run 50094561070 has completed successfully with all 11 official steps. Its two original 120-second-bounded compiler calls exited 0 in 0.007685 and 0.007478 seconds and reported identical 6,704-byte objects. The five complete log exports (103 parts) are retained, and all 87 input identities and 266 logical output paths match the reviewed collector. Direct object and complete artifact byte readback remain pending. COMPARE's complete original 2,725,258-byte saved-review gzip has now also been read directly from commit d553ad1 and matched byte-for-byte. These component results retain the full Linux HOLD boundary.

The COMPARE saved-data result is now fully retained and root-qualified from successful run50082545310:50 original archive members,37 source files and6 complete evidence inputs,2,207 ordinary records,six pre-entry aliases and4,426 ordered original ledger events. Its one original saved-data child exited0 in0.565116seconds. All2,213 checked-row identities,complete statistics and original64-member model envelope match. No HIA model or compiler was rerun. The original98 artifact data reader also has a reviewed correction for the actual579-file ZIP prefix; the earlier root-path failure remains preserved, and corrected inner recovery is a separate pending attempt.

The SUM original two-call compiler workflow is now activated on this development branch after independent and root source review. All87 source paths, the complete original262-member tool archive and698 logical source records,32 exact evidence files and the full266-path prospective output layout are bound. The original810,457-byte views compiler and both120-second compiler-call limits remain fixed. A successful new run, whole object and complete artifact readback remain pending. The COMPARE original two-call observer also passed full source review with43 fixed paths and an unchanged unbound prerequisite gate; its actual saved-data result will be bound separately.

The original98-link artifact recovery now has independent and root source review of its two exact data readers. It binds the successful run50078267297 and25,671,912-byte ZIP, preserves all49 outer and246 nested original members plus their raw/packing copies, and saves the2,583,256-byte image as inert data for later independent review. Its actual download and image qualification remain pending. ADD's first remaining range launch returned `launch_unknown`; its original start and failed same-job state lookup are preserved. No subsequent range or assembly is treated as successful.

**ADD prefix verified; renewable range transport reviewed.** The one prefix-copy job completed with exit0 and complete durable output. Its42,991,616-byte source and copy have identical SHA256 and Git identity; the original timed-out file remains read-only. The connector's short-lived URLs can return a different file identifier on refresh. The reviewed17540 data helper therefore binds each actual returned identifier through a strict seven-field raw descriptor, while keeping the original run,artifact,size/SHA256,prefix,20 byte ranges and every resource limit fixed. Requests and segment reports retain that exact non-URL descriptor; wholeZIP SHA256 is mandatory after assembly. The earlier fixed-transfer proposal expired before any fetch and remains preserved as unexecuted history. Root review `e3dce9e1eee62c354afbc8336b73a0451c9f0424` permits the remaining conditional data sequence; complete artifact and object review are still pending.

**SUM original-compiler input binding reviewed.** The two-call observer source and its one-literal binding are now retained with independent and root reviews. Root reread all42 fixed source roles (41 unique blobs;1,620,134 bytes), reproduced the complete five-patch READ-to-SUM source inverse, and verified all16 bound definitions unchanged. Both complete original evidence archives (66 model members and51 saved-review members) were read through CRC/ISIZE and full member identities/modes; the exact31 model files plus one saved-review report total5,044,288 bytes. They bind the actual2,028 ordinary results plus6 pre-entry refusals and2,034 saved records/4,068 ledger events. The original1c restorer,43-file views toolchain and58c compiler remain; two120-second original compilations and89 retained output files are prospective pending the CI collector. See `validation/linux-percpu-counter-sum-compile-source-8180/root-source-review.json` and `validation/linux-percpu-counter-sum-compile-bound-8180/root-source-review.json`. Full Linux and live capture/publication remain HOLD.

**ADD artifact continuation source reviewed.** The original download reached42,991,616 of63,478,593 bytes before its unchanged600-second timeout (exit124); its19 original records and partial-file hash are preserved in `validation/linux-percpu-counter-add-batch-original-compile-ci-50066430049/recovery-attempt-01/`. The reviewed data helper copies that prefix into a fresh directory and defines20 exact missing intervals with one HTTP request and a60-second hard/network deadline each. Its range tree retains a96-file/128MiB total gate. WholeZIP identity must match the original API before the offline adapter and unchanged inner reader run. The offline adapter preserves the original4,338-byte ZIP validation/report tail. Root source review `8f0858937d219899b7385619e3d97b9506b9ffd3` qualifies this data continuation; actual range, ZIP and object results remain pending. Original compiler/model success is unchanged.

**Original graph and READ compilation results retained.** Original98 graph CI [50078267297](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50078267297) and READ original-compiler CI [50072152146](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50072152146) completed successfully. The complete original logs, three API records per run and respectively six/five unmodified log exports are preserved under `validation/combined-outline-original98-link-ci-50078267297/` and `validation/linux-percpu-counter-read-original-compile-ci-50072152146/`. Root read back every retained raw byte and all253/92 export parts. The graph reports one original static link of98 objects,109 exports,93 imports and130 CALL relocations; READ reports two identical5,000-byte outputs from the original58c compiler. The25,671,912-byte graph ZIP and43,031,804-byte READ ZIP still require complete artifact readback. Their original image/object reports remain observations until that readback and independent byte review; the11 stack bindings remain unset and full Linux acceptance remains HOLD.


The [COMPARE saved-data CI](docs/linux-percpu-counter-compare-saved-review-ci.md) is now activated after its [independent](validation/linux-percpu-counter-compare-saved-review-ci-8180/independent-review.json) and [root](validation/linux-percpu-counter-compare-saved-review-ci-8180/root-source-review.json) source reviews. Its 37 sources and six raw evidence files total 4,042,530 bytes; one saved-data child must preserve both outputs and all 50 original archive members. The child retains the 2,400-second limit and all existing archive/log limits. The actual result remains pending. The preceding SUM gzip has also passed [complete direct readback from its published commit](validation/linux-percpu-counter-sum-saved-review-ci-50069147785/published-binary-readback.json).


The [actual SUM saved-data review](docs/linux-percpu-counter-sum-saved-original-result.md) is now qualified by the [root custody review](validation/linux-percpu-counter-sum-saved-review-ci-50069147785/root-custody-review.json). Run `50069147785` completed one original data-review child in 1.266508 seconds. Its complete 51-member archive, 44 source/evidence inputs, 2,034 checked records and 4,068 original ledger events are retained and verified. The 2,028 ordinary records include 1,732 successful shapes and 296 shape refusals; six aliases remain pre-entry refusals. Signed C overflow equivalence stays open outside representable intermediate sums. The next step is the separately reviewed original two-compiler observer; live counter capture and runtime integration remain pending.


The [COMPARE saved-data reader](docs/linux-percpu-counter-compare-saved-review.md) and its [exact original-run binding](docs/linux-percpu-counter-compare-saved-actual-binding.md) now have separate root [source](validation/linux-percpu-counter-compare-saved-review-8180/root-source-review.json) and [binding](validation/linux-percpu-counter-compare-saved-bound-8180/root-binding-review.json) reviews. Fifteen complete literal changes recover the READ reader baseline, and binding changes only one data literal while all 37 definitions remain identical. The original 64-member archive, all six raw evidence files and four log exports were checked in full. The planned independent numerical review retains full signed64 comparison, strict low32-product threshold, six pre-entry alias refusals and all 4,426 original ledger events. Its actual saved-data run is still pending; route1 still requires a genuine precise sum, and C signed overflow/abs-MIN equivalence remains open.


The [original 98-object link collector](docs/disk-init-combined-outline-original98-link-ci.md) now has completed [independent](validation/combined-outline-original98-link-ci-source-8180/independent-source-review.json) and [root source reviews](validation/combined-outline-original98-link-ci-source-8180/root-source-review.json). This checkpoint activates only its exact development-branch collector/workflow aliases. The root review checked all 30 source inputs (4,063,056 bytes), the complete old 122-member archive, and all 111 original runtime input roles (6,181,563 bytes), including the two retired objects. The one original 600-second graph child retains its 60-second original linker and all original archive limits. Its new image, independent image review and five-root stack result remain pending; the 65,536-byte boot-stack gate is unchanged. SUM saved-data run `50069147785` and READ original-compile run `50072152146` have official successful conclusions; their complete original artifact reviews are next.

The corrected add_batch original-compiler CI [completed successfully](validation/linux-percpu-counter-add-batch-original-compile-ci-50066430049/root-log-observation.json): all 11 official steps passed and all five original log-exported files were recovered without alteration. Its two original compiler calls reported identical 8,112-byte outputs; complete artifact and direct object-byte review are still pending. FOLD's verified original-gzip prefix now reaches 2,533,376 of 18,408,147 bytes, with the subsequent SSH read failure retained.

The [FOLD original compiler result](validation/linux-percpu-counter-fold-original-compile-ci-50045197076/CURRENT.md) now has a complete preserved 4,648-byte ELF and independent/root data reviews. Both original compiler calls returned the same object; all eight ELF sections, the single effects14 export and the complete 258-file original identity/mode map match. All 83 source inputs were rehashed. The already-read artifact's segmented Git transport remains partial at 2,304,000 of 18,408,147 compressed bytes; no runtime or stack acceptance is asserted.

The [read original-compiler collector](docs/linux-percpu-counter-read-compile-ci.md) is activated after independent and root source review of all 78 fixed inputs. A context-bounded correction restores the unchanged original compiler length of 810,457 bytes; the unexecuted erroneous draft is retained as history. The exact READ seven-field saved-review mapping is preserved. The two original compiler calls and complete 235-file artifact custody remain pending; READ_ONCE capture, caller selection and live counter updates remain open.

The [sum independent saved-data CI](docs/linux-percpu-counter-sum-saved-review-ci.md) is now activated with the exact bound reviewer, collector and workflow. Independent and root source checks cover all44 whole inputs, the unchanged original process/limits and the51-member output contract. Its single child will recompute the retained2034 records and4068 ledger events using the reviewed saved-data reader; the actual result is pending. The compare model's two compressed binary artifacts have also passed full reads from exact published commit efb5fb917cffcaa57c24640d20aeb6e596b064c7.

The [complete compare original-model result](validation/linux-percpu-counter-compare-source-model-ci-50062842565/README.md) now passes root custody:2207 ordinary returns plus6 separate pre-entry refusals,all64 archive files,2213 original trace rows and4426 ledger events. All8840 complete before/after guarded allocations were byte-checked against the retained index and plan. The original driver ran once for3.171716 seconds. A separate saved-data arithmetic review and original compilation remain pending; route1 still requires an authentic precise-sum fallback.

The add_batch compile collector now has a [reviewed restoration-schema correction](validation/linux-percpu-counter-add-batch-compile-ci-mapping-fix-8180/root-integration-review.json). Its first CI attempt50059404526 failed before output creation or either compiler because one expected saved-review row contained an extra field absent from the frozen original contract. The32-byte correction preserves exact whole-row equality, all28 model rows and the original compiler/limits; the complete failed log and API records remain retained. A new source revision will run the unchanged two-call observer.

The [98-object graph binding](docs/disk-init-combined-outline-vm-account-actual-binding.md) now pins the complete original FOUR compiler report, independent ELF review and both real replacement objects. Root verified all five literal changes, the unchanged original graph functions and the111-path restoration contract. The [stack consumer](docs/disk-init-combined-outline-vm-account-sharded-stack.md) now accepts the exact sharded producer schema and checks its three source copies and six receipts; all11 future-result pins remain pending. The original linker, image review, objdump and stack analysis still must produce their actual results.

The [counter-sum saved-data binding](docs/linux-percpu-counter-sum-saved-review-binding.md) now fixes the completed original run, all66 member identities and all2034 records. One actual-evidence literal and its header note changed; all37 complete functions remain identical to the reviewed reader. Root independent review checks all38 future inputs and the complete original statistics against the retained raw reports. The separate saved-data CI still has to produce its actual result.

The [counter-sum saved-data reviewer](docs/linux-percpu-counter-sum-saved-data-review.md) now has independent and root source review. It checks the retained original records using an independent signed64-plus-signed32 integer sum, one final modulo64 result and final-only positive clamp. The original66-member archive, full guarded allocations, ordered byte access and4068-event attempt ledger stay intact. Actual evidence binding and the saved-data run are the next steps; the HIA source model is not rerun by this reader.

The [four-original-compiler results](validation/disk-init-stack-decomposed-sharded-original-compile-ci-50043118057/README.md) now include the complete41,088-byte ordinary object and199,848-byte VM object. Each original compiler produced two identical outputs. Independent byte review checks the complete ELF layout and VM seven-export/eleven-import/nineteen-CALL contract. Root custody verifies all1,020 original ZIP members and18 nested archives, recovering987 canonical files plus16 same-byte role aliases. The actual98-object link and five-root stack result remain the next gates.

The [counter-compare campaign](docs/linux-percpu-counter-compare-source-model.md) now has independent and root source review. It fixes the original17640 model and25 complete inputs, preserves19 original definitions and adds independent signed-integer checks for strict rough thresholds, wrapped unsigned32 products, full64-bit exact ordering and the required precise-sum fallback. Its2207 ordinary cases and6 alias cases are an unexecuted finite plan; actual model results remain pending the separately reviewed CI.

The [counter-add-batch compiler CI](docs/linux-percpu-counter-add-batch-compile-ci.md) now runs the reviewed original two-call compiler observer on this development branch. Independent and root review cover all87 fixed inputs,29 preserved evidence files,49 restored toolchain files and the complete261-file conditional output layout. The existing compiler, four-word ABI, effects14 and archive/process limits are unchanged. Actual object bytes and complete artifact custody remain pending the new run. The two original sum-model gzip files also have complete direct binary readback at their published commit.

The [counter-read compiler binding](docs/linux-percpu-counter-read-compile-binding.md) now fixes the original1080-return model and complete1086-record saved-data review. Independent and root review check the one changed prerequisite literal,16 unchanged definitions,34 original source inputs and all25 restored files. The saved-review gzip has also been read directly from its exact published Git commit. The original two-compiler collector is the next execution step; no new read object is claimed.

The [98-object static-link source](docs/disk-init-combined-outline-vm-account-analysis.md) now accepts the exact sharded original-compiler report interface and checks its three saved source copies and six prerequisite receipts. Three whole-file inverse patches, nine unchanged definitions and the complete original downstream linking checks pass independent and root review. Actual object identities and their independent output review remain unbound until complete artifact recovery.

The [new HIA counter comparison](docs/linux-percpu-counter-compare.md) now implements separate rough-plan and exact signed64 comparison entries. Its planner preserves the pinned unsigned32 batch/CPU multiplication and strict threshold; a fallback requests an authentic precise sum. Independent peer review accepts all14 frozen references, the original2403-byte helpers and both ABI entries. The corrected source package and metadata have full-byte readbacks. Original model/compiler results and live caller binding remain pending.

The [four-compiler actual prerequisites](docs/disk-init-stack-decomposed-sharded-bound-compilation.md) now pass independent and root source review. Only the prerequisite hash changes in the original observer; all16 definitions and57 fixed sources remain unchanged. Six exact original receipts bind176 evidence files, including the complete original anonymous union gzip. The [bounded collector](docs/disk-init-stack-decomposed-sharded-original-compile-ci.md) is now activated after independent and root full-source review. All129 input roles,176 original evidence files,605 restored toolchain files and987 canonical output paths are bound;18 groups preserve all1003 logical roles under the unchanged128MiB global cap. The original four-compiler result and complete uploaded artifact remain pending.

The [complete original add_batch model evidence](validation/linux-percpu-counter-add-batch-source-model-ci-50021174663/README.md) now establishes2,764 ordinary model returns and six distinct pre-entry alias refusals. Root custody checks all59 archive members,28 model files and all original source copies, reports and invocation records. The [saved-data reader source](docs/linux-percpu-counter-add-batch-saved-data-review.md) now has independent root review of29 fixed references,16 complete inverse patches,22 unchanged functions and the full59-member original interface. Its one-literal actual-evidence binding now also passes independent root review, preserving all37 functions and binding33 runtime input files. The [single saved-data CI](docs/linux-percpu-counter-add-batch-saved-review-ci.md) is now activated after root independent review of all39 fixed source/evidence inputs and the complete46-member output contract; its [complete original result](validation/linux-percpu-counter-add-batch-saved-review-ci-50033147522/README.md) now passes root custody:all46 members,2770 checked records and5540 original ledger events, from one0.96605-second data-only reviewer. The [original two-compiler observer](docs/linux-percpu-counter-add-batch-original-compile.md) now passes independent and root source review:all43 fixed inputs, five complete inverse patches,12 unchanged definitions and the87-file output contract. Its [actual evidence binding](docs/linux-percpu-counter-add-batch-compile-binding.md) now also passes independent and root review:one prerequisite literal,16 unchanged definitions and29 original evidence paths. The complete original compiler collector and actual compilation remain pending.

The [single fold saved-data CI](docs/linux-percpu-counter-fold-saved-review-ci.md) is now activated with the exact successful1793+3 original-model evidence. Independent and root source review verify all35 source inputs, six raw evidence inputs, unchanged original I/O/process handling and the complete48-member output contract. Its [complete original result](validation/linux-percpu-counter-fold-saved-review-ci-50025766557/README.md) now passes root custody:all48 members,1796 checked records and3592 original ledger events; the [actual original-compiler prerequisites](docs/linux-percpu-counter-fold-bound-compilation.md) now pass root review. The only source change binds the exact039b model and55b740 saved review; all16 definitions,40 fixed sources and31 restored evidence paths remain original. The [original two-compiler CI](docs/linux-percpu-counter-fold-original-compile-ci.md) is now activated after independent and root review of all83 fixed inputs,258 logical paths and18 outer members. Actual compiler results remain pending. The reviewer adds no model or compiler execution.

The [new HIA captured sum](docs/linux-percpu-counter-sum.md) now folds the global64-bit count and a length-derived list of signed-low32 local values, then applies the SMP-positive clamp only to the final total. Both UP roles reuse the existing identity export. Root independent review covers all14 fixed references, the exact original2403-byte helper suffix and the bounded-offset/all-input-before-output argument. The new source has two exports,5functions and22blocks. Its [original17640 campaign](docs/linux-percpu-counter-sum-source-model.md) now passes independent and root source review:25 fixed dependencies,11 complete inverse substitutions and17 unchanged original definitions. The finite plan contains2028 ordinary cases and six alias attempts; derived40758-step/depth3 maxima and the complete saved-byte bounds fit the existing limits. The [single original-model CI](docs/linux-percpu-counter-sum-source-model-ci.md) is now activated after independent and root review of its exact30 inputs,31 model files and66-member archive. The [complete original result](validation/linux-percpu-counter-sum-source-model-ci-50045657577/README.md) now passes root custody:2028 ordinary entries/returns,six pre-entry refusals,2034 whole records and4068 original ledger events from one11.317915-second driver. All66 members and31 model files are preserved. Independent saved-data numerical review and original compilation remain pending.

The [HIA counter read snapshots](docs/linux-percpu-counter-read.md) now preserve the pinned Linux configuration difference: ordinary read and UP read_positive return all count bits unchanged, while SMP read_positive maps negative signed64 to zero. Both entries require separate exact8-byte views and capture all input before writing. Independent root source review checks all9 frozen references, the unchanged2403-byte helpers and the original six-word/effect contract. The [original17640 campaign source](docs/linux-percpu-counter-read-source-model.md) now passes independent and root source review:18 fixed dependencies,11 complete inverse substitutions,17 unchanged original definitions, and a finite planned1080ordinary/six-alias recipe. The [single original-model CI](docs/linux-percpu-counter-read-source-model-ci.md) is now activated after independent and root review of all22 sources, unchanged single-child handling and the complete51-member archive contract. The [original two-compiler template](docs/linux-percpu-counter-read-original-compile-template.md) also passes independent and root source review:34 fixed inputs,12 unchanged generic definitions,two672-byte-metadata exports and74 prospective output files. Its actual prerequisites remain unbound. The [actual original model result](validation/linux-percpu-counter-read-source-model-ci-50028407932/README.md) now has complete51-member custody:1080 ordinary returns,six separate alias refusals and one0.71541-second driver. The [saved-data reader](docs/linux-percpu-counter-read-saved-data-review.md) now has complete independent source review and a root-reviewed one-literal binding to all51 original members. All37 definitions remain unchanged and29 exact readonly inputs are fixed. The [single saved-data CI](docs/linux-percpu-counter-read-saved-review-ci.md) is now activated after independent and root review of all35 source/evidence inputs and the complete42-member output contract. Its [complete original saved-data result](docs/linux-percpu-counter-read-saved-review-ci-50042163283.md) now passes root custody:all42 members,1086 checked records and2172 original ledger events, from one0.414736-second data-only reviewer. Compilation, READ_ONCE capture and live caller integration remain pending.

The original fold-model CI [run50008073814](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50008073814) has now completed successfully with **1,793 actual ordinary entries and returns plus three separate pre-entry refusals**. Its [complete original evidence](validation/linux-percpu-counter-fold-source-model-ci-50008073814/README.md) includes all63 archive members, 30 model files, both original reports, all28 CI/25 model source copies, original invocation receipts and the complete four-export log. Root custody review checks all bytes, hashes, modes and fixed-source mappings. The original process exited0 in1.916715seconds; independent saved-data qualification and original compilation remain separate pending prerequisites.

The [actual-bound batch compiler adapter](docs/linux-vm-committed-as-batch-original-compile-bound.md) now freezes the original 2,283 model returns and three alias refusals together with the independent 2,286-record saved-data review. Root review verifies the sole prerequisite-hash substitution, all 16 unchanged complete functions, 28 fixed source files and the complete 23-file evidence-root mapping. The original unbound observer remains intact. The [separately reviewed batch compiler CI](docs/linux-vm-committed-as-batch-artifact-only-compilation.md) is now activated: two unchanged original58c calls,70 exact input files and an86-member outer archive preserving217 logical originals. Its explicit artifact-only-v1 contract retains the complete gzip in the mandatory artifact and exports four small original files plus an outside descriptor within the same24MiB log cap. Both independent and root reviews preserve all original process/archive gates. Official run50023838996 has now completed successfully with both original compiler calls and a58,042,727-byte uploaded artifact. All five bounded log exports and both raw compiler/restoration reports are fully recovered. The [complete original artifact recovery](validation/linux-vm-committed-as-batch-original-compile-ci-50023838996/README.md) now passes independent and root custody review:304 ZIP members,217 logical originals,70 exact source inputs and both identical6992-byte objects. Root checks the complete5866-byte text identity and352-byte ABI metadata without executing the object. The earlier policy export failure stays unchanged.

The new [HIA per-CPU counter fold](docs/linux-percpu-counter-fold.md) implements the protected slow-path numeric postcondition: sign-extend the current local count, add the signed contribution into the global count with exact wrapping, and return a zero local count. Independent and root source reviews cover the complete 24-byte input and 16-byte output relation. Its [ordinary source-model driver](docs/linux-percpu-counter-fold-source-model.md) has also passed independent and root review: 24 frozen dependencies, complete guarded-byte observations and a 1,793-case finite recipe plus three pre-entry alias attempts. The [single original-model CI](docs/linux-percpu-counter-fold-source-model-ci.md) has now completed successfully and its complete63-file archive has passed root custody review. Actual counts match the1,793 ordinary-case/three-alias recipe. Independent saved-data qualification now passes for all1796 original records; original compilation remains pending. The [saved-data reviewer](docs/linux-percpu-counter-fold-saved-data-review.md) and [original two-call compiler template](docs/linux-percpu-counter-fold-original-compile-template.md) have now passed source review. They preserve the complete original evidence and compiler interfaces. The [saved-data reader's actual binding](docs/linux-percpu-counter-fold-saved-data-review-bound.md) now has independent root review: only its description and closed actual-evidence literal change, all37 functions remain byte-identical, and35 complete runtime inputs bind the original63-member result. The official pure-data CI and full48-member custody now pass; the original compiler prerequisite is being bound. CPU ownership, locking, interrupts and publication still require runtime integration.

The new [HIA per-CPU add-batch plan and retry](docs/linux-percpu-counter-add-batch.md) now has independent and root source review. Its two public entries preserve the full loop cursor, compute the signed threshold and exact low32 CAS operands, and re-evaluate that threshold after a failed-CAS observation while preserving the old high32 cursor. Both entries capture every input word before writing a complete 40-byte result. Its [ordinary model driver](docs/linux-percpu-counter-add-batch-source-model.md) has now passed independent and root source review: 22 fixed dependencies, the unchanged original17640 core, a finite recipe of 2,764 ordinary cases and six pre-entry aliases, and complete guarded-byte and invocation-ledger readback. These are planned counts. The [single original-model CI](docs/linux-percpu-counter-add-batch-source-model-ci.md) is now activated after independent and root review of all26 fixed inputs, the unchanged single-child framework and complete59-member evidence contract. Its successful [run50021174663](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50021174663) now has complete original59-member custody:2,764 ordinary entries/returns, six separate pre-entry refusals,2,770 trace records and5,540 ledger events. The original child exited0 in5.866346seconds; independent saved-data review and original compilation remain pending. Actual CAS, protected slow reread and original-C overflow/minimum-absolute target equivalence remain open.

The latest qualified static image is the [96-object brk mlock graph](docs/disk-init-brk-mlock-analysis.md),
with 107 unique exports, 93 import records and 130 external CALL relocations.
It retains 93 exact objects from the preceding
[94-object data-admission graph](docs/disk-init-brk-data-analysis.md), replaces
only its VM frame with the seven-export mlock version, and adds the closed
mlock admission and `may_expand_vm` objects. All imports and complete signatures
are bound. One original static link produced the 2,570,128-byte zero-entry ELF;
independent review re-read 223 paths and reconstructed every text and metadata
binding. The image remains an inactive analysis artifact.

The new [HIA brk admission](docs/disk-init-brk-data-admission.md) binds the
192-byte policy payload to the same v2 context, brk state, mapping generations
and raw syscall request. It performs the original raw minimum/RLIMIT_DATA
decision before same-page or shrink handling. Its new composed entry returns
the full current break on a data-limit refusal and reaches the unchanged
provider route only after admission. The old public entries remain present;
the active caller still needs an explicit migration to this new entry.

The subsequent [closed mlock admission](docs/disk-init-brk-mlock-admission.md)
recomputes and binds all sixteen brk plan words before applying the original
future-lock predicate to growth. Its [new composed entry](docs/disk-init-brk-mlock-vm-frame.md)
places that check after a successful original plan and before physical
preparation, allocation and publication. Both sources have independent static
reviews. The complete [2,474-case ordinary source campaign](docs/disk-init-brk-mlock-admission-source-model.md)
has now passed an [independent audit](docs/disk-init-brk-mlock-saved-model-review.md) of all saved cases, full input bytes and
original operation counts, without rerunning HIA. Four
[original compiler invocations](docs/disk-init-brk-mlock-original-compile.md)
produce two identical outputs per source: a 29,192-byte closed object and a
200,440-byte composed object. Independent review re-read 693 paths and checked
both complete ELF layouts and metadata. Those objects are now bound in the
96-object image above. Their [original stack analysis](docs/disk-init-brk-mlock-component-stack.md)
requires 32,896 bytes for admission and 82,432 for the composed syscall under
the unchanged capacity policy. The latter exceeds the 65,536-byte boot stack
by 16,896 bytes; its 179,712-byte syscall margin excludes actual caller debt
and interrupt nesting. Independent review checked every saved instruction byte,
213 local frames and 1,233 reached CALL equations without rerunning Analyzer.
The same unchanged saved-data reviewer also passed
[in CI at source e950164](docs/disk-init-brk-mlock-saved-model-ci.md), with the
whole original 40-member artifact and raw logs preserved.

The [VM growth-limit predicate](docs/linux-may-expand-vm.md) projects the pinned
Linux `may_expand_vm` return decisions, including RLIMIT_AS precedence and the
zero-soft-data-limit exception. Its 2,444 ordinary source calls and independent
trace review passed. Two [original compiler invocations](docs/linux-may-expand-vm-compile.md)
produce the same 4,448-byte object, with full ELF/metadata byte review. That
object is now included in the qualified 96-object static image. Active MM
ownership, accounting capture and a live call route remain open.

The [data and executable mapping classifiers](docs/linux-vm-mapping-class.md)
are now separate HIA scalar sources with an independent source review. They
preserve the pinned x86-64 downward-stack bit tests, including ignored flag bits.
The [frozen author's actual write/check](docs/linux-vm-mapping-class-author-check.md)
produced all eight generated files with exact byte equality. A later original
compiler batch completed four calls. Its [retained and recovered evidence](docs/linux-vm-mapping-class-evidence-recovery.md)
preserves the complete original stdout and the exact 117,340-byte report;
the two original classifier object files remain unavailable after the temporary
directory reset. Their scalar HIALNK01 profile remains separate from the views graph.

The two [VM accounting snapshots](docs/linux-vm-stat-account-snapshots.md)
now preserve the pinned `vm_stat_account` numeric update for explicit disabled
and enabled shadow-stack configurations. They read a 48-byte observation and
write a disjoint 32-byte counter result, preserving signed-delta conversion,
modulo-u64 arithmetic and exec-before-stack-before-data priority. The frozen
author reproduced all eight source products. One [original source-model campaign](docs/linux-vm-stat-account-source-model.md)
completed 2,866 calls and eight pre-entry alias refusals; a separate
[saved-data review](docs/linux-vm-stat-account-saved-model-review.md) rebuilt
all numeric outputs, complete allocation comparisons and ordered access digests.
The [fixed original compiler batch](docs/linux-vm-stat-account-original-compile.md)
then produced two 7,096-byte objects, each reproduced by two complete compiler
outputs. Independent byte review covered 197 paths, both complete ELF layouts,
47 source inputs, 43 toolchain files and all 101 original artifacts. The full
original outputs and raw reports are archived. Live MM provenance,
volatile/atomic publication and native integration remain open.


The new [Linux overcommit snapshots](docs/linux-vm-commit-policy.md) implement the pinned commit-limit calculation and admission decision in ordinary HIA, with explicit signed/unsigned conversions, administrator and process reserves, and an exact rollback-request record. A 64-step HIA divider preserves the original wrapped-product-before-division order without adding an opcode. Both HIA source reviews are complete. The [ordinary source-model campaign](docs/linux-vm-commit-policy-source-model.md) now also has independent and root source reviews: it uses the unchanged original model, a direct integer-division oracle, complete guarded buffers and original access receipts. The [branch-only original-model CI](docs/linux-vm-commit-policy-model-ci-template.md) has completed successfully in [run49985890428](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49985890428). Its [complete original evidence](validation/linux-vm-commit-policy-source-model-ci-49985890428/README.md) retains all 43 run files, 3,745 ordinary returns and six separate pre-entry alias refusals; two byte-custody reviews check the full archive, reports, logs and all source copies. The independently and root-reviewed [saved-data CI](docs/linux-vm-commit-policy-saved-review-ci.md) completed successfully in [run49995113070](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49995113070). Its [complete 38-file result](docs/linux-vm-commit-policy-saved-review-ci-49995113070.md) preserves the actual independent numeric review of 3,745 ordinary records, six pre-entry refusals and all 7,502 original attempt-ledger events. Independent and root custody checks cover every original member, source copy and full export. The reviewer made zero new HIA source-model or compiler calls. The [bound original-compiler CI](docs/linux-vm-commit-policy-original-compile-bound-ci.md) now fixes the complete 65-input chain and has passed root source/binding review. Its [recovered original compiler result](docs/linux-vm-commit-policy-original-compile-ci-recovery.md) confirms two unchanged-compiler exits of zero and identical complete 12,320-byte objects, with 672 bytes of metadata for the two exports. Root checked the full saved ELF structure and metadata. Recovery read every member of the original 81-file outer archive and 49/60/20-file nested archives. The parent CI remains failed at its original 24 MiB full-log export gate; the original object, raw reports and failure are preserved together. Genuine MM observations and per-CPU accounting integration remain pending.

The new [committed-as batch calculation](docs/linux-vm-committed-as-batch.md) implements the SMP x86-64 per-CPU accounting threshold in HIA, including exact 64-bit division, policy scaling, the CPU floor and INT_MAX clamping. The source, byte interface and mathematical relation have independent reviews. Real configured CPU counts and synthetic wrap32 inputs are explicitly distinguished. The [ordinary batch campaign](docs/linux-vm-committed-as-batch-source-model.md) has passed independent and root source review with sixteen frozen inputs, a direct integer-division oracle and full guarded-buffer receipts. Its 2,454-case static upper bound is not an observed case count. The independently reviewed [branch-only batch CI](docs/linux-vm-committed-as-batch-source-model-ci.md) completed successfully in [run49992399812](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49992399812): 2,283 ordinary returns and three separate pre-entry alias refusals in one original driver process. Its [complete 47-file evidence](validation/linux-vm-committed-as-batch-source-model-ci-49992399812/README.md), both raw reports, full log exports and all 20 CI/17 model input copies have passed root byte-custody review. The [independently reviewed saved-record checker](docs/linux-vm-committed-as-batch-saved-review.md) now binds the complete successful original archive through an independently and root-reviewed single-child CI. All 27 source inputs and six complete evidence files are fixed. Its [actual saved-data CI](docs/linux-vm-committed-as-batch-saved-data-ci-result.md) completed successfully in [run50002147932](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50002147932): one 0.815885-second reviewer process checked all 2,283 ordinary records and three separate pre-entry refusals, including 4,572 original ledger events. Independent and root custody reviews recovered all 40 original members, the complete 2,286-row check output and both raw reports from four complete log exports. The original HIA model was not rerun. The [original two-call compiler template](docs/linux-vm-committed-as-batch-original-compile-template.md) has now passed independent and root source review with 28 frozen inputs, the unchanged original toolchain restorer and exact 352-byte metadata contract. The original template keeps its historical unbound digest. The separate actual-bound adapter now fixes both original reports and has passed root review of all 16 unchanged complete functions and the 23-file evidence mapping. Original compilation and live counter-policy publication remain pending.

The [98-object accounting graph adapter](docs/disk-init-vm-account-analysis.md) is now frozen with both actual accounting object identities and independent source review. It retains all 96 existing objects and prepares five component stack roots with the unchanged Analyzer and capacity policy. The new link and five-root stack analysis have not run; the latest actual image and stack results remain the 96-object results above.

The [combined outline graph template](docs/disk-init-combined-outline-vm-account-analysis.md) now replaces the two old anonymous-map and brk/MLOCK providers in place, retaining 94 original objects and the two existing accounting objects. Independent source review confirms the required 98 objects, 109 exports, 93 imports and 130 external CALLs while preserving all original reader, profile and terminal constraints. Its actual object and review identities remain pending. The [fixed original compiler preparation](docs/disk-init-stack-decomposed-original-compilation.md) retains both original toolchains and checks every saved input copy; neither template activates the runtime or claims a new link result. The [combined five-entry stack templates](docs/disk-init-combined-outline-vm-account-component-stack-draft.md) now bind the two replacements in that same image while retaining the original Analyzer and capacity policy. All new image and observation identities remain pending.

The [anonymous-map outlining candidate](docs/disk-init-anon-map-outlined.md) splits its large source function into a dispatcher and two private functions. Root review reconstructs all 70,222 original bytes from the candidate, with the original ABI and five helpers retained. Nonzero-operation paths add eight read-only request accesses under the existing stable-root contract. The [original author check](validation/anon-map-outlined-source-author-ci-49972354519/README.md) has now passed once in CI; its complete raw log, ten original run files and gzip archive were recovered and independently checked. The [original source-model attempt](validation/anon-map-outlined-model-timeout-49974611186/README.md) reached its fixed 2,400-second timeout. All 46 original run files and complete failed-run evidence are preserved and independently checked; the last complete progress line reported 1,075 of 1,190 cases, with no final model report. The [three-shard original-model workflow](docs/disk-init-anon-map-outlined-shard-ci.md) has now completed successfully in [run49991223594](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49991223594): 398, 393 and 399 ordinary cases, 2,380 original/outlined returns and six separate pre-entry refusals. All [159 original archived files](validation/anon-map-outlined-source-shards-ci-49991223594/README.md), source copies, raw reports and full exports passed root byte-custody checks. The [whole-union saved-data reviewer](docs/disk-init-anon-map-outlined-saved-shards-bound-review.md) now binds the complete three successful archives. Independent source review and root review verify the two reviewer constants, five collector constants, all 29 source inputs and 12 original evidence paths. Its [original saved-union result](docs/anon-map-outlined-saved-union-ci-recovery.md) has now been recovered from the uploaded artifact: one 32.470014-second child checked all 1,190 ordinary cases, 2,380 original/outlined returns, six aliases and all six whole histories. The complete original ZIP and inner archive were read and the raw positive child report was preserved. The parent CI still failed its original 24 MiB full-log export gate. The original permutation and [complete derived-gzip transport](docs/anon-map-outlined-union-trace-git-transport.md) are now saved in Git. Root independently reconstructed all8,539,241 original compressed bytes from22 complete remote parts and checked all131 original read ranges against the same file version. The older [single-run saved-data reviewer](docs/anon-map-outlined-saved-data-review.md) retains its original pending pins and is not supplied with a fabricated combined report. The [three-shard original compiler adapter](docs/disk-init-stack-decomposed-sharded-original-compilation.md) now has independent and root source review. It keeps all 46 original source pins and the original four compiler calls, and requires the real union result plus complete 171-file evidence before binding execution. Original compiler qualification is still pending, and separate owner branches remain above the boot capacity.

The [brk MLOCK entry decomposition](docs/disk-init-brk-mlock-stack-vm-frame.md) adds 23 private HIA helpers and removes 51 unused block parameters. Independent reviews recover all 44,718 original entry bytes and verify the other 91 function bodies unchanged, including all 43 borrows and loan ends. The candidate fits the original VM compiler's 128-name limit; the ordinary link-views source model does not accept this VM profile. Its uncompiled whole-root prediction with old children is still 74,224 bytes against the 65,536-byte boot budget. The [original author's check](validation/brk-mlock-stack-source-author-ci-49976542993/README.md) has now succeeded once in CI. All 24 original run files and the complete gzip archive passed independent custody review, including 11 author inputs and five unchanged products. Original VM compilation and actual composed-stack qualification remain pending.

The [exact-linker dependency preflight](validation/exact-original-linker-preflight-49981683749/README.md) has actually succeeded: one unchanged readonly checker inspected nine ELF nodes and 17 dependency edges, with its full original report and 11 exported files retained. Actual loader resolution and linker invocation remain pending. The [anonymous-map source-model campaign](docs/disk-init-anon-map-outlined-source-model.md) returned a failed attempt; its complete timeout evidence remains separate from the successful three-shard campaign above.

| HIA component | Retained result | Scope |
| --- | --- | --- |
| [Mlock and expansion component stacks](docs/disk-init-brk-mlock-component-stack.md) | Required capacities 32,896 / 82,432 / 12,208 bytes for admission, composed syscall and expansion | Three closures in the exact 96-object image; original Analyzer and unchanged policy; actual outer caller remains unbound |
| [VM accounting original objects](docs/linux-vm-stat-account-original-compile.md) | Four original compiler calls; two 7,096-byte objects with 5,970-byte text and 352-byte HIALVW01 metadata | Full independent object/input/output byte review; no object entry or runtime integration |
| [VM accounting source model](docs/linux-vm-stat-account-source-model.md) | 2,560 successes, 306 shape refusals and eight pre-entry alias refusals | Both fixed profiles; 513,357 ordinary allocation bytes checked; all saved numeric outputs and access digests independently reviewed |
| [Brk admission source model](docs/disk-init-brk-data-admission-source-model.md) | 739 completed calls: 330 admissions, 246 minimum/data refusals and 163 metadata/binding refusals | Complete ordinary-buffer cases; zero stores and zero composed/provider entries |
| [Brk original objects](docs/disk-init-brk-data-original-objects.md) | Two original compiler outputs each for readonly admission and composed VM; 18,360-byte and 166,520-byte objects | Complete original objects, metadata and independent byte review |
| [Brk component stacks](docs/disk-init-brk-data-component-stack.md) | Incoming-inclusive 8,384 bytes for admission and 24,256 for composed syscall | Original policy requires 29,248 and 76,864 component-only bytes; the composed entry does not fit the 65,536-byte boot allocation |
| [VM and usercopy frames](docs/disk-init-shared-frame-compilation.md) | Two original compilations per source; five VM exports and two usercopy exports | Exact objects and ABI; stable public init/usercopy names retained |
| [Shared-VM seed](docs/disk-init-shared-vm-seed-source-model.md) | 2,483 completed source calls plus three pre-entry alias refusals; 105 successful publications | Ordinary-buffer source model; 120 byte stores per success, magic last |
| [Initial-task owner](docs/disk-init-task-owner-source-model.md) | 3,374 completed source calls plus three pre-entry alias refusals | Readonly preflight, conditional publication and retirement |
| [Owner compilation](docs/disk-init-task-owner-compile.md) and [guard compilation](docs/disk-init-task-owner-guard-compile.md) | Each has two original compiler outputs and one static link | Full original inputs/outputs and independent byte review |
| [Owner startup coordinator](docs/disk-init-task-owner-start-compilation.md) | Two original compiler outputs; four-object static graph, six exports and four CALL bindings | Preflight, full-u64 context result, then conditional owner publication |
| [Component stacks](docs/disk-init-task-owner-component-stack.md) | Incoming-inclusive owner-start 7,760 bytes; guard 5,088 bytes | Original policy requires 27,376 and 19,360 component-only bytes |

The [eight-root frame stack analysis](docs/disk-init-shared-frame-component-stack.md)
retains its original 93-object image attribution and uses the unchanged
original analyzer and capacity policy. The stable usercopy
entry requires 174,400 component-only bytes against the 262,144-byte syscall
stack. The original anon-start entry requires 61,600 against 65,536 boot bytes,
leaving 3,936 bytes of policy margin, equivalent to 1,312 additional raw caller
bytes under the three-times rule. Two
indirect calls elsewhere in the complete image are retained outside these
eight entry closures; they receive no stack qualification from this analysis.

The separate [original caller-source analysis](docs/disk-init-boot-caller-source-stack.md)
finds zero additional caller RSP debt at all 20 normal boot CALL sites,
conditional on balanced preceding returns. The original stable-usercopy path
has 224 bytes of caller debt and requires 175,072 bytes with that debt included.
These conditional results bind the named original assembly and component
image. They do not qualify a newly assembled entry, a changed callback
descriptor, nested interrupts or complete architectural return.

Seed configuration, conditional owner metadata and component stack bounds still
require a real kernel-owned allocation, current-task/MM authority, actual caller
bindings, coherent policy capture and physical/architectural runtime evidence.
The complete source/model/compiler/static archives are retained separately from
the original runtime matrix below. Full Linux acceptance remains HOLD.

### Retained runtime qualification

Runtime source `255dbe3992576596bbbf57732f1fc01cb13714db` passed the complete
**82-target runtime matrix** in [run 49768412257](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49768412257).
All 34 job steps completed successfully, including provider restoration,
the final coordinated-runtime receipt and artifact upload. The
[retained original log, receipt and source readback](validation/callback-observe-full-matrix-8180-20261216/qualified-240-minute-run/README.md)
bind that exact source to **90 native objects**, 89 preserved predecessors
and 437 source inputs. Main was fast-forwarded to this qualified source.
Subsequent inactive component additions have their own source, compilation
and model qualifications. The runtime result belongs to the exact source above.

The 82 requested targets and their order were retained when the job budget
was increased from 180 to 240 minutes. The previous incomplete run is retained
as historical evidence. The successful receipt records required/configured
stack sizes of 65,056/65,536 bytes for boot, 12,448/16,384 for fault and
172,048/262,144 for syscall under the original capacity policy.

The [complete archive readback](validation/callback-observe-full-matrix-8180-20261216/archive-readback/README.md)
now preserves the original artifact receipt as well as its logged JSON.
Read-only exporter run 49904942363 hashed all 94,712 original archive members.
An independent local readback verified the complete 125 MB export and all 430
retained reports/environment files, including the 90-object build report.
These readbacks execute no kernel component and add no runtime execution credit.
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
The [memory admission integration guide](docs/linux-memory-admission-components.md)
connects those source-bound results to the missing process/MM ownership,
coherent policy capture and active-runtime requirements.

The new [192-byte MM-policy payload](docs/disk-init-mm-policy-payload.md)
passed [compile CI 49914605125](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49914605125)
at source `522a4f3f`. The [352-byte task/MM association lifecycle](docs/task-mm-policy-lifetime.md)
passed [compile CI 49916548732](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49916548732)
at source `8771a7a4`, retaining all three ordered ABI exports. Each job ran the
fixed original compiler twice, obtained identical objects, and bound complete
static text and ABI without subject, library, prelink or guest entries.
The complete [payload](validation/mm-policy-payload-8180-20261216/compile-ci/)
and [lifecycle](validation/task-mm-policy-lifetime-8180-20261216/compile-ci/)
archives were independently downloaded and every member read; both original
objects equal their retained local originals.

The [payload component stack bound](docs/mm-policy-payload-stack.md) is 11,696
bytes including its incoming CALL and requires 39,184 bytes under the original
capacity policy. Its public closure and separately retained private formatter
are distinguished; actual enclosing callers and exception stacks remain open.
The [bounded HIA source model](docs/mm-policy-source-model.md) records 575
snapshot and 1,478 payload cases. The [lifecycle source model](docs/task-mm-policy-lifetime-source-model.md)
adds 2,532 calls in complete PASS receipts, including six explicit identity-boundary
refusals and 17 persistent-storage steps. Its earlier one-call analysis-driver
failure is retained separately.

The lifecycle association admits live-child ledgers only. Default init currently
returns PID 1 and parent PID 0, which that ledger correctly refuses. The separate
initial-task owner and readonly guard above now have their own source, model and
original compilation evidence. Their installation and authority are still open.
The active default VM retains v1 ownership and publication layouts; it has not
adopted the inactive v2 candidate. A kernel-owned current-task resolver, MM pin
and coherent producer/consumer migration remain runtime requirements.

The [coverage ledger](compatibility/coverage.json) records **39 syscall rows
in progress and 383 not implemented**; `brk` remains bounded preparation.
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

All **17 acceptance gates, 422 syscall-table rows and 347 source-family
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
All 17 whole-system gates, 422 syscall-table obligations and 347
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

