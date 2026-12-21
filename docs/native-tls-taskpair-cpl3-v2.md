# Protected retained pair with nonzero TLS and actual CPL3 switching

This is a separate v2 candidate graph. It connects the existing HIA TLS SET
owner/frame path, the frozen v2 transfer and typed restore layers, a separately
versioned default-task authority, and original HIA capture / CR3 / return
terminals. The production 101-object runtime is not selected or rebuilt by this
qualification. The original zero-TLS default-task and task-pair sources and their
tests remain unchanged. Whole-Linux acceptance remains **HOLD**.

## Source and graph boundary

The authored default authority has a distinct DTATLS02 magic and version 2.
Its source is reproduced by tools/author_default_task_tls_authority_v2.py and
the exact derivation is in compatibility/default-task-tls-authority-v2-abi.json.
Original logical dispatch, cooperative yield, wait/exit and legacy-finish bodies
are preserved with function-name replacements. This version changes the
authority header, replaces the capture hardware predicate with a full retained
TLS-owner predicate, and adds the ACTIVE transfer gate to selected-frame return.
The original zero-TLS source and ABI are checked by their exact identities.

The admitted graph contains **11 objects, 53 ABI records and 21 calls**. It keeps
the entire eight-object restore graph and two original task provider objects,
and adds the new default-authority object. The unchanged gate has separate
capacities of **24 objects and 1,024 ABI records**. Its fixed component stack
requirement is **53,872 / 65,536 bytes**.

Five original raw terminals are qualified separately: SYSCALL capture, GS setup,
MSR setup, user entry and guarded CR3 switch. Their complete native instruction
bytes are preserved; they are not described as admitted typed graph members.
The linked image therefore contains 16 complete HIA objects. Assembly supplies
boot transport, fixed-root actual hardware witness capture and observation,
and the CPL3 stimulus. After initial paging setup, there is no assembly TLS write, scheduler fallback,
SWAPGS, frame-RAX publication, IRET/SYSRET, or alternate CR3-switch path.

The new authority's ordinary host qualification executes only three ordinary
objects: the authority and unchanged task providers. Its independent oracle
projects only the versioned header for unchanged logical operations and directly
models the new nonzero-TLS capture and return checks. No privileged object is
loaded into the host process.

## Protected configuration and task origin

The boot image fixes both logical configurations in a single page at physical
6 MiB. Both address spaces map every low and high alias of that page as
supervisor-only, read-only and NX. CR0.WP is enabled before configuration use.
No user PTE points to that page, the retained owner roots, authority, transfer
state, GS descriptor, kernel stacks, TSS or page tables. Both complete CR3 roots
and all ten page-table pages are captured. The verifier compares all 5,120
entries and walks every mapping, ignoring only architecturally permitted
accessed/dirty bits. It also excludes aliases into the other task's private
data, user stack and FS/GS physical pages.

The configuration binds task IDs 11 and 22, incarnations 101 and 202, epochs 301
and 402, distinct CR3 roots, the one active kernel-GS descriptor, syscall/IRQ/
fault stack locations, TSS/TR, authority address, and original logical resource
bindings. Caller-controlled user data is used only as test stimulus. It supplies
no privileged root pointer, task identity, owner cache or permission witness.

Each actual SYSCALL enters the unchanged qualified HIA capture terminal through
LSTAR and SWAPGS. The callback uses only fixed supervisor roots. Its 1,520-byte
capture witness contains the actual 112-byte hardware observation, the current
complete 1,280-byte original TLS owner/frame work root, and the immutable
128-byte transfer configuration. The HIA predicate checks current CR3, active
kernel GS, zero FS/GS selectors, nonzero cached bases, owner phase/generation/
incarnation/epoch, stack geometry, TSS/TR, kernel flags and captured CPL3 frame.

This is a single-BSP cooperative retained pair. PIC delivery is masked and IF/DF
remain clear across restore, CR3 installation and activation. The measured call
stack retains the unchanged three-times requirement plus 4,096 reserve bytes.
NMI, machine-check, nested entry, SMP, preemption, migration, arbitrary task
reuse and hardware failure recovery are explicit unqualified boundaries.

## Actual switch ordering

For an ordinary arch_prctl SET, the new authority captures and delegates the
actual raw frame. The callback copies a binding from the selected protected
owner into its separate binding buffer and calls the unchanged HIA frame
adapter. The original owner advances its generation only after the actual
typed SET receipt is accepted. Legacy finish permits only RAX to change in the
saved user frame. Selected-frame return additionally requires transfer ACTIVE,
matching logical selection and the configured identities/resources.

For a cooperative yield:

1. The new authority captures the actual current user frame.
2. The transfer guard observes the current task and strictly newer capture
   serial before logical dispatch changes selection.
3. Original HIA logical yield selects the other retained runnable task.
4. The typed restore wrapper freezes both complete owners, takes a fresh
   original snapshot and applies incoming FS followed by incoming user GS.
   Full u64 returns and all receipt words are checked. It stops in phase 6.
5. The original HIA CR3 terminal compares actual old CR3, validates candidate
   alignment/address width and IF exclusion, then writes the configured root.
6. The callback rereads actual CR3, TLS bases, active kernel GS, selectors,
   TSS/TR and stack witness. Activation requires the destination, unchanged
   incoming owner and the same authority capture serial.
7. Only ACTIVE transfer state with matching logical selection permits the
   HIA selected-frame pointer. The original capture terminal returns that frame.

Restoration does not mutate either owner, generation, incarnation, epoch or
cached base. It is not another Linux SET. The independent replay compares every
byte of both read-only roots and the full transfer state at preparation,
post-restore and activation boundaries.

Any failure after an attempted write remains fail-stop; no return is made from
pending, FAILED or partially applied state. The version supplies no rollback,
reset or recovery API. Ordinary injected failure controls and saved-copy
mutations are not hardware fault-injection tests.

## Guest qualification contract

The PC and Q35 runs require a fixed 16-entry sequence. Each task first sets GS,
then FS, yields, changes FS, yields, changes GS and yields again. Tasks use
different nonzero virtual base offsets and different physical TLS pages with
task-specific sentinels. This proves actual MSR restoration as well as CR3
isolation. Subsequent user instructions read legal mapped FS/GS locations.

Per successful boot the verifier requires seven actual CR3 switches, eight
applied SET requests, fourteen applied restore receipts, fifteen capture-terminal
returns and fourteen completed user syscalls. One terminal return starts the
other task for the first time; it is not counted as completion of an earlier
syscall. The parent's final yield remains pending when the child's explicit
observer syscall 0x7fffffff ends the test. This observer is not a Linux exit claim.

Both tasks must finish at generation 4, the capture serial at 17 and transfer
serial at 8. Six resumed yields must read the task's own retained TLS; active
kernel GS must remain unchanged. Full task GPRs/flags/selectors, all 8,192 bytes
of the two user observation pages, complete guarded roots before/after every
entry, intermediate transfer states, exact raw and selected frames, immutable
config bytes, both page-table roots and complete subject text before/after are
reread. Saved-copy rejection controls exercise provenance, returns, phases,
owner drift, page permissions, TLS readback, code binding and selected frames.

Experimental draft runs and failed development checks are preserved separately.
A final PASS requires the full frozen-source report, every source/tool identity,
sealed graph admission, complete 16-object text/metadata binding, complete
assembler relocation binding, both actual boots, saved replay and negative
controls. The capsule's report contains the authoritative completed counts.

## Existing independent single-task CI

The earlier single-task CPL3 path was published at
[1b1ba0f](https://github.com/TrillionniumFoundation/HeptaKernel/commit/1b1ba0f2244d6df82d76d0d79fd7b4fa301468d5).
[Actions run 50864010256](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50864010256),
job 156997884934, succeeded including actual capture and complete reread.
Those boots remain separate historical evidence and are not included in any
two-task totals.

## Reproduction

Use the exact qualified producers and fresh reports from one source checkout.

~~~sh
python3 -I -S -B tools/author_default_task_tls_authority_v2.py --check
python3 -I -S -B tests/default_task_tls_authority_v2_build_support.py \
  --restore-native-report /absolute/restore-native/report.json \
  --original-task-report /absolute/original-default-task/report.json \
  --output /absolute/new/pair-native
python3 -I -S -B tests/test_default_task_tls_authority_v2_host.py \
  --native-report /absolute/new/pair-native/report.json \
  --output /absolute/new/pair-host
python3 -I -S -B tests/tls_taskpair_transport_v2_build_support.py \
  --capture-compiler-dir /absolute/qualified/capture-compiler \
  --kernel-compiler-dir /absolute/qualified/kernel-compiler \
  --frame-compiler-dir /absolute/qualified/frame-compiler \
  --output /absolute/new/pair-transport
python3 -I -S -B tests/test_tls_taskpair_v2.py \
  --native-report /absolute/new/pair-native/report.json \
  --transport-report /absolute/new/pair-transport/report.json \
  --qemu /absolute/qualified/qemu-invoker \
  --qemu-binary /absolute/qualified/qemu-system-x86_64 \
  --output /absolute/new/pair-guest
python3 -I -S -B tests/test_tls_taskpair_v2.py \
  --verify /absolute/new/pair-guest/report.json
~~~

Saved verification must use the recorded decoder and its required private
libraries. Replacing a bound tool with another system binary is an identity
failure. It does not justify changing the saved report or lowering a gate.
