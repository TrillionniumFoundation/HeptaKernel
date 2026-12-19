# Isolated normal CPL3 task-pair observation

## Scope and current evidence

This observer is an isolated two-task fixture. It connects actual CPL3
SYSCALL and PIT entry to the ordinary HIA authority, the unchanged raw wait4
planner and the complete original terminal/wait object. The default disk
runtime is not modified. It does not implement fork, a general task registry,
resource reclamation, arbitrary user stacks, signals, waitid, process groups
or a general blocking scheduler.

The existing source checkpoint f15141353bb2dddadbce7e7de284b5437b269471 has
actual eight-image static evidence in
[the complete static receipt](../validation/task-pair-normal-static-20261214/README.md).
That receipt binds all 19 native objects and both ELF encodings, while keeping
the ordinary graph at 3 objects / 12 records / 4 relocations / capacity 24.
Its source checkout and absolute report identities must remain intact.
It records zero task-owner entries and zero guest executions.

The files described here are a separate authored observation layer. Until
their complete normal run and readback succeed, all guest counts below are
**planned**, not observed. A successful new receipt uses the explicit field
bounded_task_pair_runtime_qualified. Its runtime_qualified and
default_wait4_qualified fields remain false, and full Linux acceptance stays
HOLD. The distinction is intentional: a bounded fixture can establish actual
task behavior without claiming that the default syscall router now supports
this lifecycle.

## Authority and the actual architecture boundary

The parent and child have protected PID/incarnation records (1/1 and 2/1),
their own full 160-byte CPU frames, different CR3 roots and different owned
user-stack backings. The authority's selected slot is kernel private; GPR
canaries, slot numbers, callback counters and FD object handles are not
identity sources. The entry bridge reads the actual CR3 and checks it against
that protected record. It also checks the live TR selector, busy TSS
descriptor, TSS RSP0/IST1, actual entry RSP, GDTR and the absence of per-task
FS/GS bases. The exact generated code is bound by the static image proof.

SYSCALL switches from the user RSP to its independent kernel stack before
any push, CALL or user-RSP access. IRQ0 uses the real TSS RSP0 transition.
Both routes present the same complete 160-byte register order to HIA.
The authority saves the original frame; its return value is a bounded action
(parent, child or final stop), not an unchecked frame pointer. The restore
bridge accepts only the protected frame corresponding to the selected slot,
checks it with the original IRET and CR3 providers, reads the actual CR3 back
and performs IRET. A pending parent wait restores the child instead of giving
the parent a fabricated completed return.

The parent status address is always user 0x600100. When the child's CR3 is
active, that same user address refers to the child's private backing. The
HIA call therefore receives the separate supervisor RW/NX alias at 0xa00000,
which both page-table roots map to the parent's physical 0x600000 page.
Only four status bytes are written by HIA. This is a fixed, already mapped
page contract; it is not general usercopy. The observer compares all 4096
parent-page bytes around every HIA entry and all 12288 owned bytes for each
task after completion, including both stack canaries.

Child exit60 or exit_group231 first makes the child EXITING and removes its
runnable bit. The original terminal publisher then records the low eight
exit-code bits in normal wait status. With an armed parent, HIA recomputes
the original raw wait plan against the new ledger epoch, consumes it once,
writes the four-byte status and restores the parent's actual waiting
continuation. Otherwise it selects the parent, which performs the later
wait. The child frame and resources remain allocated. No slot is reused.
The fixture qualifies only one thread per task, including its exit_group
case.

## Normal matrix and independent expected behavior

The matrix has eight source cases and two QEMU TCG machines, PC and Q35:

| Axis | Values |
| --- | --- |
| Timeline | Child exits before blocking wait; parent blocks and is awakened |
| Wait selector | ANY child; exact child PID 2 |
| Child termination request | exit60; single-thread exit_group231 |
| Raw option upper word | Four fixed patterns, including the sign bit |
| Raw exit code | Four full-width values with low bytes 0, 42, 255 and 128 |

Every case first observes WNOHANG returning zero while the child is live and
the status sentinel remains unchanged. A real CPL3 PIT interrupt switches
from the parent to the child. The blocking timeline adds a normal child
yield, a real parent pending wait and a child exit that restores that saved
continuation. The parent checks PID 2, exact status and preserved registers,
then performs a repeated wait that returns ECHILD without changing status.
Finally the parent exits normally. Legal stores placed after either exit
must remain unexecuted and zero. All unexpected exceptions and refusal paths
lead to failure, never to success.

For the complete 16-boot matrix the designed new authority counts are:

| Observation | Planned count |
| --- | ---: |
| Initial authority calls | 16 |
| Real PIT capture calls | 16 |
| Real SYSCALL authority entries | 88 |
| All new authority entries | 120 |
| Completed normal syscall returns | 56 |
| Blocked parent continuations restored | 8 |
| Completed child exits | 16 |
| Recorded HIA entry trace rows | 104 |

The original raw-plan, canonical-plan, consume and terminal-publication
imports are separately attributed from the sealed call graph and the actual
paths. Their designed totals are 56, 56, 48 and 16. These are not independent
provider-entry instrumentation counts. No privileged provider is loaded in a
host process and no new ordinary native subject is called during model
preparation or replay.

## Complete trace and independent normal program model

Each actual HIA entry has one 11,136-byte trace row: the 64-byte transport
header, complete 160-byte raw frame, complete 1,280-byte authority before
the call, complete 4,096-byte parent page before the call, then the same
complete raw frame and both complete roots after the call. The observer
checks every byte of every used row and all zero bytes of the unused rows
in the 16-row trace reservation. The successful full matrix compares
2,850,816 bytes of that reservation, including unused rows, plus 20,480
bytes of final authority and 393,216 bytes of the complete parent/child
data and user-stack backings.

The oracle rebuilds initial authority and the exact canonical wait request,
288-byte plan, terminal publication, consume result and all task states
without importing the HIA implementation. It models the old provider's
admitted normal semantics, including pending waits that preserve the
parent's original RAX and continuation until wake. Before each entry, a
small interpreter follows the immutable source-bound fixture user
instructions and independently calculates every GPR, next RIP, memory
store and defined flag. It executes no machine code. It has a bounded
instruction count and accepts only the fixture's MOV, XOR, CMP, TEST,
conditional/unconditional jumps, PAUSE and SYSCALL forms.

The actual IRQ RIP can select an instruction boundary inside the bounded
parent barrier. This does not make its register values authoritative:
the interpreter must reach that exact boundary from the previous protected
frame and derive the complete frame. The sole flag exception is AF after
logical instructions, for which the architecture leaves the value
undefined. That bit alone may be supplied by the observed frame; the saved
R11 must still equal the complete modeled SYSCALL flags. RF is compared,
not taken from the observation or discarded. For this pinned QEMU 10.0.13
campaign, the model explicitly predicts RF set in the vector-0x20 IRQ frame
and RF clear in saved SYSCALL R11. Resumed branches and PAUSE consume RF
according to the same QEMU completion paths. The fixture has no repeated-string
user instructions, POPF, IRET in user code, or intentional faults. This is a
fixed-emulator model, not a claim that every x86 implementation makes the same
IRQ-frame choice; the exact source and observed boundary are described below.

Full root comparison proves the final state and recorded call boundaries.
It does not claim to observe every intermediate store inside HIA, atomic
publication to other CPUs, or physical resource destruction.

## Read-only observation after actual halt

The driver uses QMP capability negotiation and read-only register queries
while the normal program runs. After the unique success message, it first
observes the CPU at the actual expected HLT with the expected RIP. Only then
does it stop the already halted virtual machine, require paused state,
read registers once more, and issue four physical-memory dumps:

| Dump | Physical bytes |
| --- | --- |
| Complete kernel reservation | Final ELF kernel start through kernel end |
| Parent data and user stack backing | 12,288 at 0x600000 |
| Child data and user stack backing | 12,288 at 0x800000 |
| Copied user program | Exact bound user-code size at 0x400000 |

The only monitor text commands are info registers and those four exact
pmemsave commands. The saved QMP journal requires one successful response
for each numbered request, exactly one final stop, exactly one quit, and
no resume or memory/register modification. There is no GDB connection,
breakpoint, injected exception, guest patch or execution of modified
machine code.

The observer checks the final protected authority, config, initial frames,
complete trace reservation, complete parent/child backings, both post-exit
stores remaining zero, guards, all 112 control bytes, and complete copied
user program. It also checks the complete GDT, TSS and IDT, all seven page
table pages, and all original file-backed ELF section bytes. Only the
architecturally permitted page-table accessed/dirty bits and descriptor
accessed bits are accepted; other differences fail. QEMU's interrupt log
must independently contain exactly one normal CPL3 PIT interrupt whose
complete frame matches the recorded IRQ entry, and no kernel/user
exception. CPU CR3, CR0, CR4, EFER, segment state, the hidden TR cache,
the busy TSS descriptor in memory, descriptor bases, actual RSP and halt
location are independently checked.

## Fixed QEMU hidden TR cache and live GDT

These are two separate observations. For the pinned QEMU 10.0.13 binary,
the register parser requires exactly one complete TR line, selector 0x20,
limit 103, printed flags exactly 0x00008900, numeric descriptor type 9,
DPL 0 and the matching `TSS64-avl` label. It does not accept type 11 or
a second alternate label. The final-image check also binds the cached
base to that image's `tss64` symbol.

QEMU commit [98f88efe8f07067667b8d9b1a5ce9551d34036c1](https://github.com/qemu/qemu/commit/98f88efe8f07067667b8d9b1a5ce9551d34036c1)
is the fixed v10.0.13 source. Its
[`helper_ltr()`](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/seg_helper.c)
loads the available descriptor into the hidden cache before setting the
busy bit in GDT memory. Its
[`cpu_x86_dump_seg_cache()`](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/cpu-dump.c)
prints `sc->flags & 0x00ffff00` and selects the label from that cached
numeric type. Thus the QMP `flags` field in this observer denotes the
printed masked value; it is not a claim to have read the entire internal
`sc->flags` word. The two original source blobs are
`8158d6175e23e2381eed7fe35e71832ede57353c` and
`a72ed93bd2f34c5a9b0bc9c58974bbd3ac3314bb`, respectively.

The existing full 72-byte GDT comparison remains separate and unchanged:
the live memory TSS descriptor must contain access byte 0x8b, numeric
type 11, with its original base, limit and all other bytes. Only the
previously admitted accessed bits of the ordinary code/data descriptors
are permitted to differ. A cache parse alone grants no GDT-memory credit.

The original second failed run started exactly one PC guest and failed
on the former `TSS64-busy` substring assertion. A read-only diagnostic
verified the original ZIP and recovered the exact line:

```text
TR =0020 0000000000151000 00000067 00008900 DPL=0 TSS64-avl
```

It also recovered HLT=1 and the normal serial marker, but the original
attempt has no dump inventory and the failure occurs before stop and
pmemsave. Its actual owner-entry count remains unknown, and no original
GDT memory readback is claimed. The complete logs and exact register
string are preserved in
[`validation/task-pair-original-artifact-readback-20261214`](../validation/task-pair-original-artifact-readback-20261214/README.md).
Both earlier failed runs retain their original results.

`tests/test_task_pair_tr_cache.py` adds only pure-text regressions:
four accepted forms of the same fixed cache contract and 33 refusals,
including duplicate/missing lines and a mixed-case duplicate, mismatched numeric type and label,
busy-cache type, present/system/DPL bits, malformed widths, selector and
extent errors. No modified instruction, native entry, guest, fault or
protected-memory probe is executed by these tests. The workflow runs
and rereads this text report before any compiler or normal guest and
binds it again in the preflight and final receipts. The new test is
included in the observation closure: native inputs remain 175, complete
image inputs remain 203, and observation inputs become 208.

This source fix still requires a fresh full 16-boot normal matrix and
complete raw-memory/trace replay. A prior diagnostic PASS cannot substitute
for that qualification.

## Exact register-file bytes

The third original run passed TR parsing and completed capture, then
failed while comparing the final QMP string with `Path.read_text()`.
The read-only diagnostic of its original ZIP confirmed that the QMP
response and saved CPU file are identical 2,052-byte UTF-8 values with
34 CRLF sequences. Default universal-newline reading instead returns
2,018 characters. This evidence, including the exact original CPU file
and original 72-byte GDT memory, is retained in
[`validation/task-pair-register-persistence-readback-20261214`](../validation/task-pair-register-persistence-readback-20261214/README.md).

The driver now writes the register response with explicit UTF-8
`write_bytes()`. `read_saved_registers()` requires exact equality of
the saved bytes and the QMP response's UTF-8 encoding before decoding.
The decoded value passed to the existing oracle preserves every original
line ending. Nothing is normalized or ignored to pass this comparison.

The existing 4-accept/33-refusal TR text campaign remains intact. A
separate 4-accept/4-refusal custody campaign uses only newly allocated
ordinary temporary files. It includes the exact original 2,052-byte
response as a source-bound fixture, verifies CRLF, LF, no final newline
and UTF-8 round trips, and rejects newline substitutions, a same-length
changed byte and a missing final line ending. Each input file's full
bytes must remain unchanged after reading; the report records complete
before/after bytes and replays them. These are inert text/file checks,
not CPU-state, native-subject or guest executions. The direct text-test
source set is now three files, while the complete observation closure
remains 208. Original native/image inputs remain 175/203.

The actual third attempt contains one captured guest and zero completed
full observations; its actual owner count remains unknown. Reading its
GDT proves what that saved memory contained, not the remaining trace or
normal matrix. The fresh full normal matrix remains required.

## Source custody, stack proof and replay

The driver requires the complete original image report and all of its
source, object, tool and output identities. It runs the original producer's
static verifier from that producer's own unchanged source checkout, then
requires the corresponding current source bytes to match. It does not
rewrite old absolute paths or infer a report from a selected ELF alone.
The original ordinary graph remains three objects with 12 ABI records and
four relocations, admitted by the unchanged capacity-24 prelink gate.
The complete image contains those original objects plus the 16 complete
Core providers, for 19 native objects.

The four independent final-image reservations remain 65,536 bytes for boot,
16,384 for fault handling, and 262,144 each for syscall and IRQ. Every peak
is remeasured from the complete final image and must satisfy
3 * peak + 4096 <= reservation. The static-only fault paths do not provide
a successful runtime completion mechanism. No legacy UD completion path or
other deliberate exception feature may be selected. The original native
stack checker remains unchanged; the isolated checker accepts only the
previously bound exact NOT RAX encoding as its one documented instruction
extension.

Preparation reconstructs all eight pure model histories and rereads them
against the same bound images. Its 60 modeled entries and planned 16 boots
are not native observations. The prepared-report verifier repeats that
reconstruction and reports zero new owner entries and zero new guests.

After each real boot, the driver saves the full raw serial and interrupt
logs, QMP requests/replies, CPU text, four binary dumps, command, result and
observation. Full qualification rereads all sources, tools and image inputs
before and after the matrix. Replay reruns the original static verifier and
all independent observations over those immutable raw files, including the
complete ordered matrix and output inventory, without starting QEMU or
loading any native subject. An unfiltered successful receipt records 120
originally observed owner entries; its replay records 120 replayed entries
and zero new owner entries or new guests.

## Fresh CI construction and receipt

The dedicated workflow reconstructs the same five released compiler
profiles used by the original ordinary graph: Core, kernel, borrowed views,
subviews and disjoint views. It retains both exact upstream revisions and
all original compiler locks. The third party source checkouts live under
the already ignored .toolchain directory. Source-state gates require both
HEAD == GITHUB_SHA and completely clean tracked/untracked repository state;
the complete status output is retained before an assertion can fail.

The workflow installs the existing exact QEMU 10.0.13 Debian package set and
requires the original emulator SHA256
d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067.
It captures the version, packages and exact binary identity. It first
checks Python syntax and constructs all eight normal assembly inputs with
zero native compilation or guest execution. It then builds the original
three-object graph, all eight complete images and four-stack proofs, and
the pure normal-program models. All static and prepared verification must
succeed before any of the 16 normal boots. The final receipt rereads native,
image, prepared and guest reports, performs complete replay, and keeps
component compile counts, pure model counts and actual guest entries
separate.

Every compiler, native graph, image, model, guest attempt and complete raw
trace directory is uploaded. The final result remains a bounded two-task
normal fixture. It grants no default wait4 route, fork, scheduler-general,
resource-reclamation or full Linux acceptance credit. The physical pages,
page tables and object slots are retained and never reused.

Selecting only one board or case produces SMOKE, never the full bounded
qualification. A failed run retains its attempt record and actual started
guest count. An unknown partial number of owner entries is recorded as
unknown, not replaced with zero. A serial PASS line, model-only preparation
or static stack receipt cannot grant runtime credit without the complete
post-halt observations and independent replay.

The driver CLI has separate preparation, qualification and replay modes:

    python3 -I -S -B tests/test_task_pair_normal_guest.py \
      --image-report build/task-pair-normal-images/report.json \
      --prepare-only --output build/task-pair-normal-prepared
    python3 -I -S -B tests/test_task_pair_normal_guest.py \
      --verify-prepared build/task-pair-normal-prepared
    python3 -I -S -B tests/test_task_pair_normal_guest.py \
      --image-report build/task-pair-normal-images/report.json \
      --qemu-binary /usr/bin/qemu-system-x86_64 \
      --output build/task-pair-normal-guests
    python3 -I -S -B tests/test_task_pair_normal_guest.py \
      --verify-existing build/task-pair-normal-guests

These commands describe the candidate workflow. The source checkpoint and
static receipts do not assert that the new guest driver has already run.
Actual normal-boot qualification requires its own complete successful
receipt.


## Fixed-QEMU RF capture and resumed execution

The fourth original run reached the complete IRQ trace comparison.
[Its original readback](../validation/task-pair-irq-trace-readback-20261215/README.md)
preserves the raw IRQ row and the prior protected parent frame. Their RIP is
the same, 0x40003c; the original RIP-hinted interpreter therefore reaches the
IRQ boundary with zero intervening user instructions. The actual saved flags
are 0x10246 while the prior frame has 0x246. The fixed original-data diagnostic
made six pure Python transitions on actual inputs, all matching their complete
recorded rows. That does not replace full user-instruction-history replay.

The model now predicts the complete frame from the protected prior state:

- IRQ snapshot: set bit 16 explicitly for the bound hardware vector 0x20.
  The observed hint still supplies only undefined AF after a logical
  instruction. It never supplies RF or any other defined flag.
- Taken or untaken JE/JNE and JMP completion: clear RF. With incoming RF,
  QEMU disables its direct-jump fast path; both branch outcomes reach
  gen_eob(), which clears it.
- PAUSE completion: clear RF through the behavior of helper_pause() and
  do_end_instruction().
- SYSCALL snapshot: clear RF before constructing both captured flags and R11,
  matching QEMU's long-mode helper. All other flags and registers remain
  independently calculated and completely compared.

These exact source paths are pinned to QEMU commit
98f88efe8f07067667b8d9b1a5ce9551d34036c1:

- [IRQ classification, pushed flags and IRET restoration](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/seg_helper.c)
- [gen_eob, branch endings and RF fast-path exclusion](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/translate.c)
- [JE/JNE/JMP and PAUSE generators](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/emit.c.inc)
- [PAUSE completion](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/misc_helper.c)
- [do_end_instruction](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/helper-tcg.h)
- [SYSCALL flags and saved R11](https://github.com/qemu/qemu/blob/98f88efe8f07067667b8d9b1a5ce9551d34036c1/target/i386/tcg/system/seg_helper.c)

The interpreter models only the fixture's observable normal events, not every
possible internal translation-block boundary. Straight-line fixture operations
do not read RF. The existing single bounded IRQ capture, resumed branches,
PAUSE and subsequent SYSCALL boundaries suffice for this program. REP,
arbitrary exceptions, signals, user flag-restoration instructions and general
hardware compatibility remain outside this observer.

The existing pure-data test retains all 4/33 TR and 4/4 persistence cases.
It additionally compares 23 complete RF-model frames, including the exact
original IRQ witness, six incoming flag values, AF/RF hint independence and
six normal branch/PAUSE-to-SYSCALL paths. Those six paths interpret 12 ordinary
instructions as data; they never execute their machine bytes. Tests require
the interpreter's RF state to clear at ordinary completion independently of
the later SYSCALL snapshot. The direct source set stays three files and the
enclosing native/image/observation sets stay 175/203/208.

The original QEMU interrupt log is emitted before the saved frame is pushed.
Its complete pre-entry flags are therefore converted through the same explicit
RF-setting rule when compared with the complete captured frame. No other flag
or register is changed, and RF remains required in that full comparison.

The complete original history equality, GDT/TSS checks, trace roots and
16-boot matrix remain unchanged. This source revision first requires a
read-only full six-row replay of the original capture and then a fresh full
normal matrix. Authoring the fix or its pure tests does not assert either
result.


## Private QMP pipes on the runtime97 integration

The runtime97 integration uses QEMU's `-qmp stdio` interface through private
subprocess stdin/stdout pipes. No filesystem-bound listener is required.
`QMPStdio` keeps complete JSON lines across fragmented and coalesced reads,
retains the received bytes, bounds each line to 1 MiB and each blocking read
to five seconds, and handles partial writes. Each attempt and complete runtime
receipt explicitly records `qmp_transport: stdio`.

The monitor command policy is unchanged: capabilities, status, register reads,
one stop after the guest reaches its normal HLT, four exact post-stop physical
memory captures, and quit. No resume, debugger mutation, protected-memory probe
or deliberately faulting guest was added. The independent normal history,
complete register/frame comparisons and all sixteen PC/Q35 cases remain
required. `tests/test_task_pair_qmp_stdio.py` exercises framing, event and
response handling, raw byte custody, partial writes, EOF, timeout, size bounds,
command rejection and initialization cleanup without running a guest.

This additional test makes the observation source set 209 files; the original
native/image sets remain 175/203. The earlier 208-file counts above describe
historical revisions. The first filesystem-listener attempt is retained as an
execution-environment startup failure and contributes no observed HIA entries
or guest qualification. A separate fresh stdio matrix supplies any subsequent
runtime evidence; transport tests alone grant none.
