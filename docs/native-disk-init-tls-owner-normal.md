# Normal resident-init TLS and IRQ campaign — source checkpoint

This checkpoint authors a normal request generator, independent byte oracle
and two-boundary read-only observer for the complete 103-object owner-aware
timer candidate. It has not
assembled a user program, executed a kernel provider, booted a guest, or
established a runtime qualification. The complete runner is source-only. The already successful standalone timer compile and the
independent SET terminal campaign keep their original attribution.

## Required predecessor

The runner must first verify the complete result of
tools/build_disk_init_tls_owner_runtime.py. Required gates include the
actual seven-object native mixed prelink receipt, all 103 original objects
and both ELF images, 31 exact native call sites, complete callback and
physical ownership bindings, and the boot, fault, syscall and IRQ stack
proofs under their unchanged capacities and 3× plus 4096 policy. The
conditional full-image IF-exclusion proof is mandatory. A standalone
timer object or a 102-row prefix is insufficient.

The full static candidate c73812f4e98a6449f7478bca9268193a11efd166 is the
source parent. Its actual static workflow result is a prerequisite, not a
result supplied by this document. No compiler, lock, provider, runtime
assembly, checker, or existing matrix is changed here.

## Normal request inventory

Each authored image has 21 requests: 18 recognized TLS calls and three
original getpid calls. The TLS calls comprise eight SET calls, four per
domain, and ten GET calls, five per domain. The intended later matrix is
PC/Q35 times two independently assembled user images. Thus 84 returns and
72 TLS invocations are planned, not observed.

Both images explicitly load the existing legal user data selector 0x3b
into FS and GS before the first callback. The first successful SET in each
domain must clear that actual selector. No direct FS/GS selector write occurs
after protected-owner registration. The sequence changes each base, repeats a SET value, resets each
base to zero, and finishes with nonzero FS and GS bases. All nonzero bases
are inside the existing fully allocated 16 KiB user DATA view. No access
through an arbitrary FS/GS-relative pointer is introduced.

Every GET writes exactly eight bytes inside a fully allocated buffer with
16 bytes of independently patterned data on each side. Variant A uses an
owned initial DATA destination for GET_FS and the existing legacy COPY
view for GET_GS. Variant B reverses these choices; its DATA destination
crosses the already owned DATA2/DATA3 boundary. No unmapped, protected,
freed or deliberately invalid memory is tested. The same output
allocations are reused by subsequent GET calls.

The request generator uses only the four implemented arch-prctl options
and original getpid. High bits of selected requests/options are retained
in variant B to check the documented low-u32 dispatch and full-u64
request custody. It does not send an unknown arch-prctl operation or
treat that delegated boundary as implemented.

## Independent observations and model

tests/disk_init_tls_owner_runtime_support.py reuses only the existing
normal user ELF/allocation transport. It adds a bounded user-owned delay,
a visible FS-selector observation, and a final stable register/flags loop.
The runtime never reads the observer's completion token or an IRQ quota.
The normal runner uses external read-only QMP observation plus
stop/resume/quit. It will not import or call the old timer corruption
campaign.

The model predicts all 16 KiB DATA, 4 KiB STACK and 4 KiB COPY bytes,
including all return registers, visible selector records, the exact GET
payload and surrounding bytes, complete output snapshots, copy hashes,
initial stack and the ordinary PUSH/POP RFLAGS residue. Expected physical
copy segments come from the original independent loader/PMM six-page
prediction, not a native allocation or copy reply. This initial-map model
does not extend the original anonymous or heap ownership contracts.

The canonical 20-word plan expectation reuses the independently authored
ordinary arch-prctl oracle. The protected 1024-byte owner expectation is
separate: fixed resident-init slot/incarnation/image 1, actual invocation
serial, immutable plan, complete last SET receipt, complete original
copy request/plan, consumption state and raw-frame identity are modeled
from the request history. Expected per-call owner rows are model
intermediates; only actual externally saved owner snapshots may count as
observations. A current return and the corresponding serial remain
necessary; an old APPLIED record is not independently authoritative.

At each of two final CPL3 stops the observer compares the
complete owner and user roots, actual user FS/GS bases and selectors,
the original resident descriptor, final raw frame and all idle GPRs.
Between those stops the same machine must service additional real IRQ0
entries while its user GS base remains nonzero. Complete context and user
roots must remain unchanged across this additional IRQ service. All
original loaded executable text must match the sealed image.

Actual active-kernel-GS checks are made by the bound original capture and
new timer paths. HMP's user GS field is an independent user-state
observation; it is not an independent reading of the inactive kernel-GS
MSR. The report must distinguish these sources rather than claiming that
a user-mode register snapshot directly proves every MSR domain.

## Attribution and retained limits

Five initial-owner copy plans/transfers per image are expected from the
source-selected successful routes. These are not an instrumented native
import counter. Runtime return counts and IRQ events must be derived
from the actual retained user journals and hardware logs. The source
model must not manufacture a PASS or an execution count.

This remains the single resident init context. The protected constants
are not a general PID registry, reusable incarnation, current-task
scheduler authority or a new image epoch. Successful exec, unknown
arch-prctl operations, arbitrary user selector/FSGSBASE changes, nested
interrupts, NMI/SMI/migration/SMP, fault recovery and full Linux acceptance
remain outside this normal campaign. The complete old matrix is
preserved and still needs its own actual results.

## Runner and readback

The source runner is tests/test_disk_init_tls_owner_runtime.py. Its only
execution entry requires an already verified STATIC_BUILT 103-object
runtime report, the exact pinned QEMU wrapper/binary, and a fresh output
directory. It does not compile another native HIA object. It assembles
only fresh normal user input programs and creates their ext2 disks.

The complete four-case run has no filtered PASS mode. It retains full QMP
requests, hardware traces, both complete memory snapshots, every expected
root and model journal, fresh user source/object/ELF, tool/source identities
and a manifest of every output file except the self-referential top-level
report/manifest. Nested case reports are included. Actual syscall counts
come from the observed user counter after exact journal comparison; the
protected invocation count comes from actual owner memory after complete
owner comparison. IRQ totals come from the original hardware trace and
the actual timer counter.

The --verify path rereads the complete original static runtime, native
gate, four stack proofs, current and saved source inputs, tools, disk/user
inputs, QMP log, all artifacts and every saved observation. It reconstructs
the same independent byte model without writing new expected files or
starting a QEMU process. The report keeps replay guest and subject counts
at zero. The second snapshot only adds an observation and IRQ-liveness
comparison; it does not double-count the already completed syscalls.

Even a future normal PASS leaves runtime_qualified and
default158_qualified false. Separate fields distinguish the bounded
resident-init four-option normal subset and nonzero-user-GS timer subset
from general task ownership, unknown options, image replacement, the
unchanged old regression matrix and full Linux compatibility.

## Failure evidence

The launch intent is saved before `Popen`; it is not an execution count. A separate start record is persisted immediately after `Popen` returns successfully. A failure receipt reports confirmed QEMU starts and unconfirmed launch intents separately, preserves the number of fully completed cases and their known return count, and leaves total subject entries unknown. If a launch lacks a confirmed start record, the overall boot count is also unknown. A failed first or later case therefore cannot retain a misleading zero-boot total. These are reporting rules; no deliberate failing guest or altered subject is added.

The full parsed hardware-event stream is checked at every privilege level. Any parsed vector below 32 is recorded as an exception and rejects the normal result; any other non-IRQ0 event also rejects it. The report derives its recorded-fault count from those actual events, rather than assigning a constant zero after checking CPL3 alone. This strengthens the read-only observer and adds no fault-producing input.

## Explicit selector initialization boundary

The generated ordinary user ELF names `tls_selectors_begin` and `tls_selectors_ready` around its two legal FS/GS loads. The original bootstrap does not explicitly initialize inherited visible FS, so hardware IRQs before `tls_selectors_ready` are retained separately and do not receive a claimed inherited-selector equality result. They must remain inside the initial ordinary user prefix and have zero user GS base, as required by the original cold-owner timer path. From `tls_selectors_ready` onward, every IRQ tuple must match a state derived from the exact normal request sequence. Both final snapshots still require the complete modeled FS/GS tuple, all GPRs and the full roots. This boundary does not admit arbitrary changes after initialization or protected-owner registration, and the new labels add no kernel instruction or test control.
