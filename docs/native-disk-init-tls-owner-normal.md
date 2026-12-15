# Normal resident-init TLS and IRQ campaign — source checkpoint

This checkpoint authors a normal request generator and independent byte
oracle for the complete 103-object owner-aware timer candidate. It has not
assembled a user program, executed a kernel provider, booted a guest, or
established a runtime qualification. The normal observer/runner is still
being authored. The already successful standalone timer compile and the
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

Both images start with the existing legal user GS selector 0x3b and a zero
FS selector. The first successful SET_GS must clear the actual user GS
selector. The sequence changes each base, repeats a SET value, resets each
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
The normal runner will use external read-only QMP observation plus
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

At each of two final CPL3 stops the forthcoming observer must compare the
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
