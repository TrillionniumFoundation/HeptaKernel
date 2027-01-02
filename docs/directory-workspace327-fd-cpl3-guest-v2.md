# Complete CPL3 directory matrix under owner-v2 workspace leases

This v2 fixture carries every public input from the original
[whole-call CPL3 matrix](../tests/ext2_dir_whole_call_dispatch_v1_cpl3_cases.py)
through the existing two native owner-v2 domains and live 327-page workspace
lease. The v1 fixture, its nine source files, original object admissions and
stack policies remain separate and unchanged.

**Current v2 qualification: the complete r3 campaign and independent saved
replay PASS. All ten original cases ran on PC and Q35: twenty real guests,
62 whole calls, 1,728 public HIA returns and 1,008 complete trace records.
All 161 pure checks, thirty saved trace controls, thirty-three transport
controls and fourteen ELF projection controls per linked case also PASS.**
The r1 boot-admission failure and r2 parent-flags checker failure remain
preserved below. Complete campaign archival readback and hosted CI remain
pending. Default production routing is unchanged, native device reads are
not claimed, and full Linux acceptance remains **HOLD**.

## What changes

The earlier [v1 composition](directory-workspace327-fd-cpl3-guest-v1.md)
proved the actual CPL3, owner-v2, VM-state and lease connection, including
a shared cursor across roots. Its directory experiment had four whole calls
per board. V2 supplies all original public requests to the same HIA sources
and object graph. This migration needs no new HIA planner, terminal,
enumerator or dispatcher implementation.

The new [case catalog](../tests/directory_workspace327_fd_cpl3_guest_v2_cases.py)
calls the original six complete-directory specification functions. It
extracts the four original fault/shared-cursor definitions from their checked
source AST with a narrow permitted syntax and only the original raw-frame
constructor, edge address and full-u64 mask. It does not call the old legacy
owner fixture or manufacture legacy owner bytes.

The new [C driver](../tests/directory_workspace327_fd_cpl3_guest_v2.c)
is exactly derived from the frozen v1 C source. It changes input selection,
the case descriptor, dynamic schedule counts and the root handoff. The
original eight direct-terminal controls remain in full. The separately
checked source transform is in
[the v2 build support](../tests/directory_workspace327_fd_cpl3_guest_v2_support.py).

The capture assembly, syscall-start object, initial-IRET object, 22 ordinary
objects, seven privileged/entry objects and one User-view caller remain the
same original components. Each linked case must independently prove all 30
complete native object texts, ordinary metadata, declared rel32 bindings,
typed User-view imports and the original cap24 union gate. Only permitted
relocation words may differ from original object text. No privileged subject
is loaded into a host library.

## Original public matrix

The table contains original independent expected results, not reported native
outcomes. Negative values are shown as signed errno for readability; the
observer compares the complete 64-bit architectural values.

| Original case | Whole calls per board | Expected results in original order | Coverage |
| --- | ---: | --- | --- |
| whole-real-root | 2 | 11184, 0 | Original 8 MiB ext2 image, 81 live records, complete walk |
| whole-65-records | 2 | 1560, 0 | More than one private record budget |
| whole-129-records | 2 | 3096, 0 | Multiple private budgets and a nonzero high 32-bit count |
| whole-over-4096 | 2 | 6720, 0 | One public result larger than 4096 bytes |
| whole-exact-count-cookie | 3 | 1536, 24, 0 | Exact public byte budget and retained cookie |
| whole-small-remainder | 3 | 1536, 24, 0 | Incomplete remainder is not published as a record |
| whole-NUL-fault-before-body-retry | 4 | -14, 24, 56, 0 | Unmapped terminating NUL, retained cursor and retry |
| whole-partial-second-NUL-retry | 3 | 24, 56, 0 | Completed prefix survives a later copy refusal |
| whole-cross-page-shared-cursor | 4 | 24, 32, 24, 0 | Mapped crossing, dup and one shared open description |
| whole-errors-before-complete-retry | 6 | -9, -14, -22, -22, 80, 0 | FD-before-count ordering, readonly code destination, signed low32 count and full original register binding |

There are 31 public directory requests per board, 62 across the required
PC/Q35 matrix. The original matrix's larger outer-entry totals include setup,
snapshot and entry preparation; they are not 72 directory calls per board.

Every case starts with the original FD initialization and open request, with
open flags zero. The shared-cursor case also keeps the original dup request.
No expected public result is passed in a guest stimulus. The immutable
64-byte case descriptor contains only version, index, request count, split,
setup count and input-image length. The setup array contains only actual
request arguments. User code is regenerated from every complete original
160-byte input frame and is bound to the assembled syscall instruction,
return RIP, capture frame and return stores.

Root 1 executes the first public request. The fixture then preserves the
wrong-root lease refusal, releases token 19 under root 1 and claims token 21
under root 0. Root 0 executes every remaining original request in its
original order against the same workspace and open description. No seek or
extra directory request is inserted. The final release reaches token 24;
the terminal observation occurs under root 1. Thus public cursor and
complete-record semantics must hold across the actual root handoff.

## Complete owner and entry contracts

Each real guest retains the original lease phase: 50 instrumented public HIA
returns, the existing hardware-fault controls, boot-derived ownership checks
and all twelve physical task frames. The original observer is retained with
only the already qualified context-backing extent and stride substitutions.
The actual native context views remain 122880 and 65600 bytes.

Each task has a 126976-byte backing slot: the original 122880-byte context,
the 160-byte dispatcher raw frame and 3936 guarded bytes. The planner admits
the genuine owner-v2 domain at offset 40960 with length 16384 and reads the
actual initial-frame array at 41088. Native VM initialization consumes the
original complete 24704-byte paging-initializer output; the original bind
entry then populates the 64-byte configuration cache.

The privileged terminal retains its original contract: complete ordinary
planner admission occurs first, then terminal checks bind the frozen plan to
actual CR3, parents, generation, selected frame and actual PTE state. The
terminal is not described as an independent full-PMM-graph validator.
Every direct two-segment refusal checks all selected segments before any
store. The whole-call observer retains the original rule that a successfully
completed earlier record prefix can remain committed after a later refusal.

The original 65536-byte lease stack and separate 262144-byte CPL3 stack keep
their original factor-of-three capacity rule and 4096-byte reserve. V2 runs
the original linked native, C transport, Capture and initial-IRET stack
proofs for every case. The resident fence remains 0x5de000.

## Immutable snapshot placement

The original real-root fixture image is 8388608 bytes. It does not fit beneath
the existing 0x300000 directory-stack boundary. V2 therefore adds one
independent .directory_snapshot load segment at physical and virtual
address 0x4000000, with ELF flags 4, file size equal to memory size, and a
maximum size of 0x800000. The original resident, stack and task-pool
boundaries remain unchanged.

Both the linked ELF64 and the complete converted ELF32 image must satisfy all
of these checks before their actual loading projections are prepared:

- Exactly the four declared load segments, with flags 5, 6, 6 and 4.
- Identical physical and virtual load addresses, correct alignment, complete
  file bounds and pairwise nonoverlapping loaded memory.
- Exact section-to-segment offset relation, image symbol bounds and complete
  image bytes; no truncated final byte or extra zero-filled snapshot tail.
- Complete allocated-section equality between the linked and converted image.
- Every other allocated section and load segment remains under the original
  resident fence; both original stack capacities remain exact.

The snapshot starts at the upper boundary of both task-managed arenas.
The original native paging initializer already creates supervisor identity
large-page mappings there. V2 checks both actual roots, parent entries and
the required low-PD entries; a full 8 MiB snapshot uses indices 32 through 35
with physical leaves 0x4000000, 0x4200000, 0x4400000 and 0x4600000.
The original native graph requires flags 7 on PML4[0] and PDPT[0], because
those shared ancestors also serve the original user mappings. Only their
Accessed bit may vary; a nonleaf Dirty bit is rejected. Each snapshot large
leaf retains flags 0x83 with USER clear, and only its Accessed/Dirty bits may
vary. The shared user-capable ancestors do not make the snapshot user-accessible.

Read-only here is the ELF load-segment contract. The retained supervisor
large-page mapping is writable; this fixture does not claim hardware
read-only enforcement, a new default-allocator reservation, intermediate
write detection or a production device-snapshot path. Separate complete
initial and final physical dumps must both equal the original source image.

## Multiboot loading regression and exact ELF projections

The first actual v2 campaign reached the original C boot entry, then stopped
with T03 instead of the required T05 breakpoint. A separate diagnostic
execution of the identical failed ELF stopped at the original fatal entry
with the required hardware T05 reply and RDI equal to 10001: the first
native boot-memory call had refused its inputs. The original r1 campaign,
its source copies and both diagnostic attempts remain preserved.

The actual Multiboot information block was still at 0x9500. Its commandline
pointer was 0x4800000 and its bootloader-name pointer was 0x480005a. The
retained HIA boot_string accepts only the low-memory view or the existing
extra view from resident_end through 0x5df000. Consequently the actual
commandline was outside both views; boot_commandline correctly returned
full-u64 -95. The original native boundary and strict stop check were
retained.

This behavior follows the pinned
[QEMU 10.0.13 Multiboot loader](https://github.com/qemu/qemu/blob/v10.0.13/hw/i386/multiboot.c):
the Multiboot block and E820 table have fixed low addresses, while auxiliary
strings follow the page-aligned highest ELF load address. Including the
64–72 MiB snapshot in the Multiboot kernel therefore placed those strings
above the admitted extra view. The guest has 128 MiB RAM and its original
bootstrap maps the first GiB, so this was not a RAM-size or bootstrap-page
mapping failure.

The corrected build retains the complete four-segment ELF32 image and
constructs two strict program-header projections:

| Actual loading file | Selected original PT_LOAD records | Allowed header changes | Loader |
| --- | --- | --- | --- |
| boot32.elf | First three, original flags 5, 6, 6 | e_phnum becomes 3 | Original QEMU -kernel path and original entry |
| snapshot32.elf | Fourth, original flags 4 | e_phoff selects that original record, e_phnum becomes 1, e_entry becomes 0 | Exactly -device loader,file=... with no cpu-num |

Every other file byte remains identical to the complete converted ELF.
Replay reconstructs both projections and verifies their actual PT_LOAD
payloads, physical addresses, memory lengths and zero-fill extents. Together
they must partition all four original load records exactly: no added,
overlapping or omitted loaded byte. The final linked native object binding
and both original stack proofs still apply to the same code bytes.

The [QEMU generic-loader implementation](https://github.com/qemu/qemu/blob/v10.0.13/hw/core/generic-loader.c)
sets the CPU program counter for a file only when cpu-num is specified.
The exact argv forbids that option, force-raw, an address override, another
file, an omitted device or a duplicate device. The snapshot file has no
selected executable load segment and does not replace the original CPU
entry.

The failed r1 ELF has a real final low load endpoint of 0x5d5378 and a
resident_end of 0x5d6000. The projection preserves the actual unaligned BSS
length; it checks that QEMU's page-aligned endpoint equals resident_end.
It does not extend a load segment to manufacture a matching boundary.
The reconstructed low loader metadata starts at 0x5d6000 and fits below
0x5df000.

The same actual low-memory captures now verify the original Multiboot magic,
information-block address and flags, zero module count, E820 address,
commandline and loader pointers, complete commandline bytes and the qemu
name at both stops. No actual Multiboot byte is rewritten by the fixture.
The high snapshot's full initial and final physical captures remain
mandatory.

## Independent complete-byte replay

The [v2 observer](../tests/directory_workspace327_fd_cpl3_guest_v2_observer.py)
retains the original whole-call model, copy helpers and public transaction
checker function code objects in private namespaces. It substitutes only
the already qualified independent owner-v2 planner model and owner-v2
physical-page mapping. It never feeds legacy owner metadata to the guard.

Every trace record contains 40 full-u64 header words followed by complete
lease-before/after state, both context slots, both paging images, all
1339392 workspace bytes, twelve complete physical task pages, raw
before/after frames, the direct plan and the direct request. One record is
1701248 bytes. Case index and original request count are fixed header fields;
the actual six terminal arguments remain separately recorded.

The expected schedule comes from the source-bound case catalog, never from
the observed trace. The observer checks all byte transitions, root identities,
lease tokens, original public results, original complete record order,
fault prefixes, directory cookies and final cursor. Final trace state is
also checked against the complete final QMP physical and frame captures,
actual counters, immutable admission structures, loaded text/rodata and
stack-bottom guards.

For a case with N original directory requests and S original FD setup calls:

| Item | Count per guest |
| --- | ---: |
| Original lease-phase public returns | 50 |
| New lease returns | S + N + 5 |
| New FD setup returns | S |
| Whole-directory calls | N |
| Direct planner returns | 8 |
| Direct terminal refusal returns | 8 |
| VM init and bind returns | 4 |
| Syscall-start return | 1 |
| New instrumented public returns | 26 + 2S + 2N |
| All instrumented public returns | 76 + 2S + 2N |
| Initial IRET entries | 1 |
| Capture entries | N + 2 |
| Normal user returns | N |
| Trace records | 40 + 2S + 2N |

The complete two-board cohort therefore requires 1728 public returns,
62 whole calls, 20 initial-IRET entries, 102 Capture entries, 62 normal user
returns and 160 direct-terminal refusals. Its 1008 trace records contain
1714857984 bytes. Internal oracle steps are not counted as additional
instrumented native entries.

## Raw transport and saved controls

V2 retains the v1 QMP/RSP clients and exact hardware-stop protocol. The
validator is derived from the frozen original function with five explicit
source substitutions, whose inverse must restore the original function.
The only added protocol operations are complete initial and final physical
snapshot dumps. The successful fixed protocol has **35 QMP commands and
six GDB commands**.

The complete QEMU argv, raw QMP requests/responses, integer IDs, ordering,
asynchronous events, raw RSP acknowledgements, packet checksums, stop replies
and both EOFs are mandatory. The actual final stop RIP, CPL, CR3, RAX,
selectors and flags remain fixed by the linked source. Final R12 and RSP
are tied to the linked Capture callback stack contract. No memory or
register write is admitted.

The complete existing QEMU qualification still binds 171 runtime files and
the 50 loaded library identities. Saved verification reads their complete
bytes, modes and inventories without booting QEMU. Each real guest and
saved replay also binds both snapshot commands to their actual physical
address, full extent, output path and successful raw response.

The native campaign requires thirty trace/final-memory corruption controls.
They cover full-u64 refusal status and argument length, wrong CR3, writes
after a second-segment refusal, context/stack/workspace guards, nonleaf
dirty state, native counters, raw original count, published result,
aggregate byte count, capture pointer, CS/RIP/nonresult registers,
committed cursor, cross-batch predecessor cookie, loaded text/stimulus,
actual final counters and truncated, trailing, duplicated or missing records.
The controls mutate saved bytes in memory and enter the semantic observer;
an outer artifact-hash mismatch is not their rejection mechanism.

Thirty-three transport controls retain the thirteen original control
function code objects and the seven snapshot checks: physical address,
complete extent, raw dump response, a content-byte change, truncation,
user-visible mapping and a nonidentity mapping. Seven further controls
change the exact kernel/snapshot loading argv, and six change the actual
Multiboot pointer, flags or string bytes. The shared snapshot and metadata
validators run directly on the modified complete saved bytes; the argv
controls enter the complete transport replay. Pure tests also truncate
actual initial/final snapshot files in a temporary synthetic transport
fixture and require the full replay to reject both.

Fourteen additional projection controls per linked case change the saved
ELF program-table selection, entry, flags, physical address, file/memory
extent, actual first/last snapshot payload byte, loaded code byte or another
original file byte. They rerun exact projection reconstruction and complete
load-partition checks without using an outer hash rejection. The fresh and
saved campaign each require all fourteen controls for each of ten linked
case images.

The actual r3 campaign and its independent saved replay both reject all
thirty trace and thirty-three transport corruptions using genuine saved
guest evidence. They also reject fourteen ELF projection corruptions for
each of the ten linked case images. The earlier pure 8 MiB transport fixture
and saved r1 ELF reconstruction remain separate source/byte checks; the
actual corrected guest qualification comes from r3.

## Reproduction

Run from the repository root. Use a new evidence directory for each campaign;
never replace a failed report with a later success. The checked-in
[workflow](../.github/workflows/directory-workspace327-fd-cpl3-guest-v2.yml)
contains the complete fresh path, including the original lease controls.

The pure checks run without a compiler, subject library, subprocess or socket
operation. An audit hook rejects those attempts.

~~~bash
python3 -I -S -B tests/test_directory_workspace327_fd_cpl3_matrix_v2.py \
  --output /absolute/new/path/matrix-python
~~~

A standalone fresh campaign needs independently qualified entry, planner and
adoption reports. These commands prepare them from restored profiles; no
ROG-specific historical report is required by CI.

~~~bash
set -euo pipefail
evidence=/absolute/new/path/directory-matrix
mkdir -m 700 "$evidence"
mkdir -m 700 "$evidence/tmp"
export TMPDIR="$evidence/tmp"

python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output "$evidence/tools"
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only "$evidence/tools"
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py \
  --output "$evidence/qemu"
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py \
  --verify-only "$evidence/qemu"

python3 -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \
  --kernel-compiler-dir "$evidence/tools/profiles/kernel" \
  --capture-compiler-dir "$evidence/tools/profiles/capture" \
  --output "$evidence/entry"

python3 -I -S -B tests/default_task_domain_usercopy_plan_v1_build_support.py \
  --core-compiler "$evidence/tools/profiles/core/native-compiler-rebuilt-2" \
  --disjoint-compiler-dir "$evidence/tools/profiles/disjoint" \
  --output "$evidence/plan"

python3 -I -S -B tests/directory_workspace327_owner_v2_adoption_build.py \
  --core-compiler "$evidence/tools/profiles/core/native-compiler-rebuilt-2" \
  --views-compiler-dir "$evidence/tools/profiles/views" \
  --disjoint-compiler-dir "$evidence/tools/profiles/disjoint" \
  --kernel-compiler-dir "$evidence/tools/profiles/kernel" \
  --output "$evidence/adoption"

python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1.py \
  --build-report "$evidence/adoption/report.json" \
  --qemu "$evidence/qemu/runtime/run-qemu" \
  --output "$evidence/original-guests"
python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1.py \
  --verify-report "$evidence/original-guests/report.json"
python3 -I -S -B tests/test_directory_workspace327_lease_guest_v1_controls.py \
  --report "$evidence/original-guests/report.json" \
  --output "$evidence/original-controls"

python3 -I -S -B tests/test_directory_workspace327_fd_cpl3_guest_v2.py \
  --build-report "$evidence/adoption/report.json" \
  --plan-report "$evidence/plan/report.json" \
  --entry-report "$evidence/entry/report.json" \
  --profiles "$evidence/tools/profiles" \
  --qemu "$evidence/qemu/runtime/run-qemu" \
  --output "$evidence/m"

python3 -I -S -B tests/test_directory_workspace327_fd_cpl3_guest_v2.py \
  --verify-report "$evidence/m/report.json"
~~~

Case subdirectories are c00 through c09. Each contains PC and Q35 evidence,
the actual generated user source/objects/binaries, duplicate byte-identical
caller builds and linked images, the complete converted ELF32 image, the
strict low-boot and snapshot ELF projections, full object bindings and its
own stack proof. A single newly compiled subject graph is shared
across the twenty guests; no unqualified native outputs are substituted.

The saved command does **not** have a zero total native/compilation count.
It compiles one Core ordinary-gate object and executes both original
ordinary gates. Subject compiler and guest counts are zero in saved mode.
Each fresh or saved matrix pass separately invokes the original disassembler
once for each of the ten linked stack proofs.

## Continuous integration and invocation accounting

The workflow restores and verifies all thirteen pinned profiles and the
complete QEMU runtime, runs the 161 pure checks, prepares fresh entry,
planner and adoption reports, retains the original real lease guests and
incorrect native implementations, runs the twenty v2 guests and independently
replays every saved guest and required corruption control.

The required stage contracts are:

| Stage | Subject HIA compiler processes | Core gate compiler processes | Native ordinary gate calls | Guest boots |
| --- | ---: | ---: | ---: | ---: |
| Entry preparation | 10 | 0 | 0 | 0 |
| Planner preparation | 8 | 1 | 1 | 0 |
| Adoption preparation | 32 | 1 | 1 | 0 |
| Original lease fresh | 0 | 0 | 0 | 2 |
| Original lease saved | 0 | 0 | 0 | 0 |
| Original incorrect implementations | 4 | 0 | 0 | 4 |
| V2 complete matrix fresh | 20 | 2 | 2 | 20 |
| V2 complete matrix saved | 0 | 1 | 2 | 0 |
| Total required by this workflow | 74 | 5 | 6 | 26 |

These are execution contracts until a completed workflow records the actual
outcomes. Host C/assembly/link processes and QEMU loader/version probes are
separate from HIA compiler counts. The fresh matrix records 60 C/assembly
transport compiles, 20 user assembler processes, 40 user/guest link processes
and 30 user/guest objcopy processes, plus its graph-specific ordinary build
tools. It adds one QEMU loader and one version probe. Saved mode adds neither
QEMU probe. The two loading projections per case are produced by pure Python,
so the fresh campaign records twenty projection-file creations and twenty
snapshot-loader devices within its twenty existing guest processes. Saved
mode creates no such files or devices. Restore/readback tools retain their
own qualification reports.

The driver freezes 580 source inputs. The workflow checks out the complete
required source directories and pinned validation capsules. Push and pull
request triggers enumerate the 629 exact dependency paths verified by the
static dependency check, including this workflow and document; unrelated
files elsewhere in those directories do not queue another 26-guest campaign.
The workflow itself and this document are also copied into the campaign
before execution. Credentials are not persisted by checkout;
the workflow uses read-only repository permissions and does not cancel a
running campaign when another commit arrives.

After execution it rechecks complete compiler and QEMU trees. The existing
mode-preserving archiver then reads back every archive member's full bytes,
size, mode and link identity. Only a successfully verified archive and its
index receive the normal artifact name. A separate raw diagnostic artifact
is used if archival verification fails; it makes no mode-restoration claim.
A successfully archived failed campaign still has its original FAIL outcome.

## Recorded v2 qualification boundary

The first pure campaign, directory-cpl3-matrix-v2-pure-r1, completed with
**112 PASS checks**, exit zero and empty stderr. Its report is 8801 bytes,
SHA256 34ed3ebcb94ea7b52e3ca0876901128b65bd05fd32392e161052d1ef79e07fcc.
The result includes all ten original public cases and all 31 public model
calls, exact full-width results, genuine independent owner-v2 domain models,
the full 8 MiB two-snapshot protocol, original v1 transport checks, source
derivations, ELF bounds, strict JSON types and all 720 six-input boot orders.

It records compiler invocations zero, native subject calls zero, guest
executions zero and an empty forbidden-operation audit. It explicitly
records guest qualification as NOT_RUN.

The frozen review package is directory-cpl3-matrix-v2-review-r1. It contains
all eight new source files, exact input copies, all 580 source identities,
the complete case catalog, pure report and full fresh/saved argv. Its JSON
and source bytes passed independent readback. The content bundle is
110871 bytes with SHA256
8a2f065c7ba521b840aab2c19f84cfd1317bf774b4bfcb91057a7bce3c1f0bdc.
The manifest is 357384 bytes with SHA256
45ded6e90ce8c3e9f1562db1cf2a2616dd927d7ae5bd716b44ed1a8b4f9d4e97.

The first actual campaign, directory-cpl3-matrix-v2-guest-r1, failed on
c00/pc before the original lease-phase breakpoint. Its debug stream was
D327:BOOT followed by D327:FAIL. The independent fatal diagnostic retained
the exact original ELF, QEMU identity and original native boot gate and
captured the loader-metadata defect described above. This failure remains
a FAIL record.

The corrected pure campaign, directory-cpl3-matrix-v2-pure-r3, completed
**148 PASS checks**, exit zero and empty stderr. It retains all prior
112 checks, adds thirteen loader-argv and actual-Multiboot controls,
fourteen ELF projection controls, projection-file readback and exact
unaligned-BSS coverage. Its report is 10372 bytes, SHA256
186753bca6f5cecdce1156a0952c7114360ab0f7ed380d76e080dcf400df5680. Compiler invocations, native subject calls and guest
executions are zero, with an empty forbidden-operation audit.

A separate pure pass reconstructed the actual failed r1 ELF into the exact
three-plus-one load partition and passed all fourteen projection controls.
Its report, directory-cpl3-matrix-v2-bootfix-r2/actual-linked-projection.json,
is 7150 bytes, SHA256
c06d22ac9ff909ce9c6b53235260235cde448b7ed5f0cbe0d530340d193ca4dd.
It changed no r1 guest evidence and executed no new guest.

The current corrected frozen eight-source package is
directory-cpl3-matrix-v2-review-rootbits-r3. The earlier bootfix-r2 source
package and both failed guest campaigns remain preserved. It retains the full 580-file
source closure, the original nine v1 source pins, exact current source
copies, the new pure report and complete fresh/saved argv. Its source and
JSON readback are separate from native qualification.

The actual r2 campaign completed the original lease phase and both whole
calls of the real-root PC case. Its debug stream reached D327C:DONE and its
complete raw stop/continue/snapshot/quit transcript was saved. The campaign
remains FAIL: the added snapshot checker expected flags 3 on both lower
parent entries, while the original HIA pg_base_expected and independent
canonical_image writer require flags 7. Actual initial and final parent
entries had their required USER bit plus hardware Accessed, without Dirty.

The minimal runtime-checker fix changes only those two expected constants
from 3 to 7. The access-only parent mask 0x20, every leaf permission,
physical identity and original native check remain unchanged. The pure
fixture now uses the original native parent roles. A complete 64-bit
mutation check covers every selected parent and snapshot leaf in both
roots, backed by the original independent paging model.

The final pure campaign, directory-cpl3-matrix-v2-pure-rootbits-r3, passed
161 checks with zero compiler, native subject and guest calls and an empty
forbidden-operation audit. Its report is 10845 bytes, SHA256
c0c3fda25eba530103fefa0ffe6a7a65670420117339cfeac687d0235dcc753f.

A separate read-only sidecar replays all 48 actual r2 PC trace records,
its two public whole calls, original lease observation, complete
35-QMP/six-GDB transcript and all 33 transport corruption controls.
It checks every bit against both actual initial and final page tables:
40 permitted single-bit changes are accepted and 1496 other changes are
rejected. Nonleaf Dirty remains forbidden. The sidecar is
READ_ONLY_SIDECAR_PASS with zero new compilers, native calls or guests;
it neither rewrites the failed r2 report nor qualifies the rest of the
matrix. The report
directory-cpl3-matrix-v2-rootbits-review-r3/actual-r2-pc-saved-replay.json
is 135376 bytes, SHA256
7c13bbae12a11d6c03596b42499f1f866a951dd393fec4024c97835aa77898a4.

### Actual r3 complete campaign and independent saved replay

The corrected campaign directory-cpl3-matrix-v2-guest-r3 completed **PASS**.
Its report is 7,484,448 bytes, SHA256
c46cfd90ebb53dec4f3460d016b22928dc9d2a9cccb31d383779129beff135a9.
The separate execution receipt directory-cpl3-matrix-v2-driver-r3/report.json
is 5,318 bytes, SHA256
532c00cedb3c4e35bfeedabb040c2d8d63a1c7627b09e1d74d4df37a6db02b74.
Fresh execution took 1,225.159263233 seconds; independent saved verification
took 106.809598408 seconds. Both processes exited zero with empty stderr.

All twenty PC/Q35 guests completed the original lease phase and the full
ten-case public-call matrix. The campaign observed 62 whole calls, 62 normal
user returns, 102 Capture entries, twenty initial IRET entries and 160 direct
terminal refusals. Its 1,728 public HIA returns consist of 1,000 original
lease-phase returns and 728 additional returns. The full 1,008 records retain
1,714,857,984 trace bytes across the twenty guests. Each guest binds its
complete snapshot, physical memory, twelve frames and raw QMP/RSP transcript.

Both fresh and saved execution enforce the unchanged 24-object-capacity
ordinary gate and the original FD admission. The thirty-object complete
native text graph, typed imports, both stack budgets, exact ELF load
partitions and original paging permissions all pass. Fresh execution records
twenty subject HIA compiler processes, two Core gate compiler processes,
two native gate calls and twenty guests. Saved verification records zero
subject compiler processes, **one actual Core gate compiler process and two
actual native gate calls**, with zero new guests. It also reruns the ten
stack disassemblies. Saved verification is not described as zero execution.

All thirty actual trace corruptions and thirty-three actual transport
corruptions are rejected in fresh and saved mode. All fourteen projection
corruptions are rejected for every case image. The full r1 and r2 failures
and their original inputs remain unchanged; r3 is a separate successful
qualification.

**Pending:** complete r3 campaign archival readback and hosted CI.
Neither pending result is counted as PASS here.

Device-derived snapshot ownership, a production allocator reservation for
the snapshot, production runtime adoption and full Linux coverage remain
separate work after this matrix migration.
