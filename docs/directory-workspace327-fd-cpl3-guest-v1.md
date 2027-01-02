# CPL3 directory calls under actual 327-page leases

This fixture joins the existing real CPL3 whole-call directory dispatcher to
two native owner-v2 task domains and the live 327-page workspace lease in one
guest. The default production runtime is unchanged. Full Linux acceptance
remains **HOLD**.

The subject HIA sources remain the existing
`src/default_task_domain_usercopy_plan_v1.hepta`,
`src/default_task_domain_usercopy_transfer_v1.hepta` and
`src/ext2_dir_whole_call_dispatch_v1.hepta`.
The planner performs the original complete owner-v2 admission. The privileged
transfer terminal rechecks the protected plan, actual CR3, parents, generation,
selected frames and actual PTEs. It does not independently repeat the entire
PMM graph traversal: the complete planner admission and protected-snapshot
precondition remain part of the composed contract.

## Native composition

The image binds 30 complete native object texts: 22 ordinary objects, seven
Kernel/Capture/initial-IRET objects, and one User-view caller. Original component
admissions remain active, and the ordinary union uses the unchanged cap24 gate.
Only declared rel32 relocation fields may change at link time. Privileged
subject objects are not loaded into host libraries. The existing native and C
transport stack analyzers and their capacity rules remain active.

The original lease phase still performs its 50 public HIA calls, 16 actual
hardware page faults, complete boot-derived ownership checks and twelve
physical task-frame captures. Its derived C declaration changes only the
backing stride of the two context slots from 122880 to 126976 bytes. Semantic
native views retain their original lengths. The original observer's complete
source is checked with only the matching context extent and stride changes.

Each slot now contains the 122880-byte system context, the 160-byte whole-call
raw frame, and 3936 guarded tail bytes. This prevents the first task's raw frame
from overwriting the second task's header. Actual owner-v2 metadata is used at
offsets 40960/16384 and actual initial frames at 41088. No fabricated legacy
owner layout is inserted into either planner or terminal.

Native VM-state initialization uses the preserved complete 24704-byte output
of the original native paging initializer. It is a read-only initial image,
not a substitute for current hardware page tables. The native bind operation
then fills the existing 64-byte configuration cache. Current CR3 and PTE
observations remain separately checked.

The directory phase claims token 19 under root 1. Real syscall 217 emits 80
bytes across a user-page boundary at 0x40004ff0, then observes EOF. The fixture
refuses that lease under root 0, releases under root 1, and claims token 21
under root 0. Root 0 observes the retained EOF cursor, performs a real CPL3
seek-to-zero request, and emits the same 80 bytes at 0x40004000. It releases to
token 24 and returns to root 1 before the terminal observation.

The immutable raw ext2 image contains two logical directory blocks,
tombstones and three live names. This is a linked fixture input; it is not
counted as a native device read, mounted Linux filesystem or pathname lookup.

## Direct terminal refusals

Eight native direct-terminal cases start with a newly generated valid
two-segment owner-v2 plan, then change exactly the specified input:

1. Legacy plan magic.
2. A different valid current CR3.
3. A stale plan generation.
4. A read-only actual PTE for the second segment.
5. Plan length 192 plus 2^32.
6. Direction 1 plus 2^32.
7. Legacy context magic.
8. A frame field taken from the legacy layout.

The second-PTE control changes the actual table after successful native
planning. It therefore exercises the terminal's check of both segments before
the first copy. Full target pages, plan, request, stage, context and real tables
are retained. The frame observation addresses come from the immutable native
pair, so changing a context frame field cannot redirect the observer itself.
The six actual terminal arguments and full-u64 result are present in the trace.

A rejected direct-terminal call must leave its targets unchanged. The original
whole-call rule still permits an already completed record prefix from an
earlier successful window; the fixture does not invent whole-call rollback.

## Complete byte observations

Each board produces 55 fixed trace records, each 1701248 bytes, for 93568640
bytes in total. The independent observer checks the fixed event schedule,
lease transitions, native VM initialization and bind, complete workspace,
contexts and guards, both paging images, twelve task frames, raw frames,
plan and request. Final trace state is bound to the final QMP memory and frame
captures.

The per-board completed-entry counts are:

| Entry class | Count |
| --- | ---: |
| Original lease-phase public HIA returns | 50 |
| New explicit public HIA returns | 40 |
| New lease calls | 12 |
| New explicit FD calls | 3 |
| Whole-directory dispatcher calls | 4 |
| Direct planner calls | 8 |
| Direct terminal refusals | 8 |
| VM-state init and bind calls | 4 |
| Native syscall-start call | 1 |
| Initial IRET entry | 1 |
| Capture entries | 7 |
| Normal user returns | 5 |

The 40 new returns are instrumented outer entries. Internal model steps and
internal provider edges are not counted as additional native calls. Returning
a required negative full-width status is still a completed entry.

## Transport custody

The transport has one exact QEMU argv constructor. Fresh execution and saved
replay both require the complete machine, CPU, memory, image, GDB endpoint and
debug/trace device arguments. The qualified launcher alone is insufficient.

One append-only JSONL stream records QMP raw lines and RSP raw packets and
acknowledgements in a single sequence. QMP requests use strictly increasing
integer IDs; replay checks every response ID and the fixed request schedule.
Both stream endings are recorded. Replay admits no additional packet, response
or trailing record.

There are two exact hardware breakpoints. The first observes the original
lease phase at its existing return boundary. The second stops at
`directory_cpl3_stopped`, after the final C callback returns zero and
after the final trace and DONE marker, immediately before the source cli/hlt.
This removes the race between observing DONE and issuing a later stop.
No GDB memory or register write is available in the admitted protocol.

The final monitor snapshot must have the exact linked stop RIP, CPL 0,
the second actual root, return RAX zero, disabled IF/DF, expected selectors and
control registers. R12 is the source-defined raw-frame pointer. The RSP
relationship is derived from the linked callback's six pushes, alignment
subtraction and native call return word, not from a particular host C
compiler's local-frame size. The original complete linked-byte and stack
proofs remain prerequisites.

The fixed successful protocol has 33 QMP commands and six GDB commands.
QMP captures both complete physical snapshots and twelve actual task pages at
each boundary. Their paths, addresses and extents are rebuilt from the original
pair and compared with the raw commands. The expected asynchronous event order
is RESUME, STOP, RESUME, STOP, SHUTDOWN.

The existing complete QEMU validator binds 171 runtime files, their full
contents, sizes, modes and exact inventory, including the wrapper, binary and
manifest. Fresh qualification records one loader invocation and one version
invocation and binds the 50 loaded library identities. Saved verification
rechecks those originals without launching QEMU. The driver rechecks the
runtime around guest execution and during saved replay.

## Saved controls and JSON stability

The original fourteen trace controls remain active: full-u64 return,
wrong live CR3, high-extent argument, first-segment write after second-segment
refusal, context guard, nonleaf dirty bit, cross-page dirent, committed cursor,
workspace tail, restored register, reserved observation word, native counter,
request version and truncated record.

Thirteen additional transport controls modify the real saved transcript or
argv and directly invoke the semantic replay validator. They cover changed
guest argv; QMP request ID order, command order with IDs preserved, response ID,
physical address, dump response and asynchronous event order; GDB stop reason
with a recomputed valid checksum, checksum corruption and negative ack; and
final CR3, RIP and IF changed consistently in both raw response and report.
These controls bypass the outer file-hash gate. They are saved-byte rejection
tests and add no guest executions.

Boot source generation admits exactly four immutable-input keys and emits
them in an explicit order. Pure Python checks exercise all 24 dictionary
permutations and their sorted-JSON round trips, and reject missing or extra
keys. Report comparisons normalize only the JSON representation of tuples and
integer keys, reject key collisions and nonfinite values, and retain full
integer precision. The byte and semantic observations themselves are unchanged.

## Dedicated CI sequence

The dedicated workflow restores the original thirteen-profile compiler
capsules and qualified QEMU. It generates fresh entry, planner and adoption
reports within that run; no ROG report is a CI input. It preserves the
standalone original lease guests, their saved replay, two compiled incorrect
implementations on both boards, and ten changed-capture controls. The new
CPL3 composition and saved replay follow those gates.

Successful-path direct operation counts are:

| Stage | Subject HIA compiler processes | Core gate compiler processes | Native ordinary gate calls | Guest boots |
| --- | ---: | ---: | ---: | ---: |
| Entry preparation | 10 | 0 | 0 | 0 |
| Planner preparation | 8 | 1 | 1 | 0 |
| Adoption preparation | 32 | 1 | 1 | 0 |
| Original lease fresh | 0 | 0 | 0 | 2 |
| Original lease saved | 0 | 0 | 0 | 0 |
| Original incorrect implementations | 4 | 0 | 0 | 4 |
| CPL3 fresh | 20 | 2 | 2 | 2 |
| CPL3 saved | 0 | 1 | 2 | 0 |
| Total | 74 | 5 | 6 | 8 |

These are stage contracts, not a claim that an unexecuted workflow has passed.
Host C/assembly/link tool processes and QEMU loader/version probes are separate
from these HIA compiler counts. The fresh CPL3 driver adds one loader and one
version invocation; its saved mode adds neither. Capsule restore/readback
probes retain their own reports. Saved replay still executes two ordinary gates
and compiles one Core gate, so its complete native/compilation count is not zero.

The workflow rechecks complete compiler and QEMU trees after execution. Its
always-run archive stage uses the existing mode-preserving archiver and reads
back every member's mode, length and full hash before publishing the archive
and index. The original outcomes remain authoritative even when a failed
campaign can be archived successfully. If archive verification fails, a
separately named raw diagnostic artifact retains partial evidence and makes no
mode-restoration claim. Concurrent runs do not cancel an existing campaign.

## Recorded qualification boundary

The retained local r2 fresh report reached PASS on PC and Q35 in 253.8589
seconds. Its independent saved command failed after 97.4712 seconds at the
exact regenerated-boot-source comparison. Fresh dictionary insertion order
differed from sorted report JSON readback. Neither the assertion nor the old
outcome was removed. The unchanged r2 tree was archived with complete readback
of 960 members.

The retained r3 then stopped at its startup QMP status check, before the first
GDB continue. The raw QEMU 10.0.13 response contained exactly running and status;
the driver had incorrectly required the removed singlestep field. The original
r3 report and raw transcript remain unchanged. The independent candidate-qemu10
repair follows the two-field StatusInfo in the
[official QEMU 10.0 schema](https://github.com/qemu/qemu/blob/v10.0.0/qapi/run-state.json).
It also retains the actual r3 greeting, capabilities and status reply bytes in
the pure client fixture and rejects the obsolete extra field.

The r3 failure evidence is also preserved in a separate regular-file archive,
`directory-cpl3-r3-regular-archive-v2/r3-regular-evidence.tar.gz`. Its 863 members
contain all 854 original regular files (23963690 bytes), the four pre-change
source snapshots, three external run logs, the original inventory and an
explicit preservation manifest. Every member passed full content, size and
mode readback into a separate extraction tree. All 862 copied source files
were checked again after archiving, and the original r3 directory remained
unchanged. The archive is 4756199 bytes with SHA256
`d60de79a833e42360327b7cc777b4f65bacc1aeecff8fecf530de6e15a0d2a37`.

The original `pc/gdb.sock` remains in place. The manifest records its socket
type, mode 0700 and the observation of zero matching `/proc/net/unix` entries;
it explicitly excludes this non-regular object from the archive. This is an
independent regular-evidence preservation result. The original r3 report
remains FAIL, and no successful original general-archiver run is claimed.
The preservation operation compiled no HIA, called no native subject and
booted no guest.

The repair passes 33 pure Python checks covering the fixed protocol,
thirteen transport mutations, actual client code against in-memory peers,
linked-assembly constraints, boot ordering and strict JSON representation,
including distinct boolean/integer and integer/float values. These checks
compile no HIA, call no native subject and boot no guest.

The subsequent local r4 fresh campaign passed on PC and Q35 in 452.2964
seconds. The independent saved command also passed in 121.6922 seconds; both
commands returned zero with empty stderr. The report binds 571 source inputs
and 30 complete native objects. Each board completed 90 instrumented public
HIA returns, for 180 across the campaign, while retaining the separate initial
IRET, Capture and normal-user-return counts above. Both complete memory
observations and both raw transport replays passed. All fourteen saved trace
mutations and thirteen semantic transport mutations were rejected.

The actual fresh command recorded 20 subject HIA compiler processes, two Core
gate compiler processes, two native gate calls and two guest boots, plus one
QEMU loader probe and one version probe. The saved command compiled one Core
gate and called two native gates, while compiling zero subject objects and
launching zero guests or QEMU probes. Its full execution count is therefore
not zero. The original r4 report SHA256 is
`653aec4d6712f95ed7d33a187e7b5e880feef233ec72e3a7039d9d36e5f94164`.

The unchanged r4 evidence was archived by the existing complete archiver.
All 964 members passed hash, size, mode and link readback. The archive
`directory-cpl3-guest-r4.tar.gz` is 8015575 bytes with SHA256
`69c0c7cc0170fb11e3946b241022f668e168e8100629c9f2004eababe70e7962`.
That preservation step added no HIA compiler invocation, native subject call
or guest boot.

### Hosted readback

The dedicated hosted run
[53279731886](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53279731886)
completed successfully at commit
`10448f7b241a682acc129e311950bf351a824704`. Job `164999433270`
passed the fresh prerequisites, both original lease guests, all four
incorrect-implementation guests, both new CPL3 guests and the independent
saved replay. The complete workflow therefore ran eight guests; the new
composition itself accounts for two.

The fresh CPL3 phase recorded 20 subject compiler invocations, two Core
compiler invocations and two native admission calls. Its saved phase
recorded zero subject compiler invocations, one Core compiler invocation,
two native admission calls and zero guests. The final thirteen-profile and
QEMU readback passed.

The hosted archive reread all 6505 members. GitHub artifact
`18458493189` is 68576611 bytes, SHA256
`142d2ab57d7ae75c0fc48f6dad03d2195905382e1f09296b77402ab912a00ca3`.
These identifiers were read from the completed job and artifact metadata;
no separate local download of that artifact is claimed here.

## Reproduction

The workflow contains the complete sequence. Restore the original profiles and
QEMU into a fresh absolute evidence directory, then generate all prerequisites:

```bash
python3 -I -S -B tools/prepare_ext2_dir_owned_count_budget_cpl3.py \
  --kernel-compiler-dir /absolute/evidence/tools/profiles/kernel \
  --capture-compiler-dir /absolute/evidence/tools/profiles/capture \
  --output /absolute/evidence/entry

python3 -I -S -B tests/default_task_domain_usercopy_plan_v1_build_support.py \
  --core-compiler /absolute/evidence/tools/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/evidence/tools/profiles/disjoint \
  --output /absolute/evidence/plan

python3 -I -S -B tests/directory_workspace327_owner_v2_adoption_build.py \
  --core-compiler /absolute/evidence/tools/profiles/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /absolute/evidence/tools/profiles/views \
  --disjoint-compiler-dir /absolute/evidence/tools/profiles/disjoint \
  --kernel-compiler-dir /absolute/evidence/tools/profiles/kernel \
  --output /absolute/evidence/adoption

python3 -I -S -B tests/test_directory_workspace327_fd_cpl3_guest_v1.py \
  --build-report /absolute/evidence/adoption/report.json \
  --plan-report /absolute/evidence/plan/report.json \
  --entry-report /absolute/evidence/entry/report.json \
  --profiles /absolute/evidence/tools/profiles \
  --qemu /absolute/evidence/qemu/runtime/run-qemu \
  --output /absolute/evidence/cpl3-guests

python3 -I -S -B tests/test_directory_workspace327_fd_cpl3_guest_v1.py \
  --verify-report /absolute/evidence/cpl3-guests/report.json
```

Use a writable task-specific TMPDIR. Each output directory must be new.
The original lease and incorrect-implementation gates remain required for the
combined CI result. Original sources, compiler qualifications, linked objects,
generated inputs and all captures must still match. Optimized Python is not
admitted.

## Remaining integration boundary

This two-board fixture establishes a specific same-image connection between
real CPL3 directory calls, two owner-v2 domains and a live workspace lease.
It does not replace the existing whole-call dispatcher regression matrix.
Extending that complete matrix to this ownership composition is separate work.

Device-produced directory snapshots, pathname resolution, concurrent runtime
ownership and default production boot adoption need their own observed
integration. No syscall breadth, hardware support, performance parity or full
Linux replacement claim follows from this fixture.
