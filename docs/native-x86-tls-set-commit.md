# TLS selector-clear and base-write terminal: source draft and live-route gap

This checkpoint adds **native_x86_tls_set_commit**, a hardware terminal
source for the new isolated kernel-tls profile. It is not another private
plan. It performs the selected selector clear and then the selected MSR
write, followed by complete register readback. No producer or subject
from this checkpoint has been executed. The existing base-only component
and its independently qualified normal fixture remain unchanged.

## Concrete source contract

The public interface is:

**(expected: readbuf32, receipt: mutbuf128, option: u32, desired: u64) -> u64**

The source types are readbuf and mutbuf; exact 32/128 lengths are checked
at runtime before payload or hardware access. The six SysV words are the
expected pointer/length, receipt pointer/length, R8D option and R9 desired
base. The new export uses contract 8, .hia.ktls, effects 62
(privilege, atomic, read, write, trap), one record and no imports or
external relocations.

The source has seven functions and 28 blocks. It was derived from the
unchanged base-only source at 45f63c, with these behavioral differences:

- The selected visible selector need not already be zero.
- After all original guards and the private ATTEMPTED publication, a
  private helper invokes the new selected constant-zero operation.
- The original one fixed-domain WRMSR follows that helper.
- Readback requires the selected selector to be zero; the unselected
  selector, unselected base and active kernel GS must retain their
  before values.

SET_FS selects c0000100. SET_GS selects c0000102, the inactive user's GS
base while the caller is in the kernel-GS-active domain. The GS clear
uses the paired SWAPGS lowering described in
[native-hia-kernel-tls-draft.md](native-hia-kernel-tls-draft.md).
It restores trusted active GS before the next helper or memory access.

The source still requires IF=DF=0, supported SET option, desired base
below the fixed exclusive 0x7ffffffff000 limit, and complete four-word
expected equality with freshly read hardware. All four expected words
are read fully into HIA locals before the first hardware sample.
CPL0, actual task identity, current CPU, active-GS authority, asynchronous
entry exclusion and root ownership are external preconditions.

The fixed Linux primary is
[process_64.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/process_64.c),
blob 2bce7b3f97ede75c37a8072872b6aa3723e0c6f5. Its current-task SET path
clears the selected index, writes the base while preemption is disabled,
and updates the corresponding cached thread base. This source addresses
the first two hardware operations under explicit caller preconditions.
It does not implement the cache, ownership or syscall route.

## Receipt and error authority

The existing 128-byte receipt layout and phases remain. ATTEMPTED is
written before either new selector modification or WRMSR. All five
after values are sampled into locals before the after fields and status
are written. APPLIED or OBSERVED_MISMATCH is written last using the
ordinary byte-store helper.

A shape, flags, option, range or stale-expected refusal preserves every
receipt byte and performs neither selector clearing nor WRMSR.
Consequently an old APPLIED receipt may survive. **Any nonzero return
must not authorize that old receipt.**

An observed mismatch returns full-u64 -5 after hardware may have
changed. It is not a precommit refusal and does not authorize rollback
or a normal Linux return. The future live caller must keep this failure
on an internal fail-stop path until a recovery contract exists.

A zero result plus the current APPLIED/0 receipt establishes only this
terminal's normal postcondition under its external preconditions.
The receipt is private ordinary memory, not an atomic publication,
an epoch token or a current-task authority.

The exact scalar statuses, all 16 receipt words, store order, helper
identities and original Linux source identities are recorded in
[the ABI](../compatibility/x86-tls-set-commit-abi.json).
The original byte helpers are reused with only their function names
changed. There is no handwritten task-cache success placeholder.

## Observed default source route

The following are source facts at main
**2ae686c3fb7ebea54d5c58483dc6008b838fdec0**, not new runtime executions.

| Existing boundary | Exact source blob | Finding |
| --- | --- | --- |
| Original raw capture author | tools/hia_syscall_capture_overlay.py, 01ca84cb1d785294e7f78d435027123f602ff846 | Entry SWAPGS activates trusted GS; callback return validates the frame, then SWAPGS/IRETQ restores the user domain |
| GS descriptor installer | src/x86_vfs_syscall_gs.hepta, 3ea6a892f367e48285fa1c7d943c2fd518b1c2f6 | Installs the trusted callback/stack descriptor in c0000102 before user entry |
| Outer usercopy route | src/disk_init_usercopy_frame.hepta, 65163288758ac3dd23f0c9714516d0688e9a75c1 | Unselected syscalls reach the existing VM frame owner |
| VM fallback | src/disk_init_vm_frame.hepta, 824a8ca2161d7bf76bf7c36019674cada39736cd | Non-VM calls reach the VFS frame bridge |
| Frame policy and result publisher | src/x86_vfs_frame_bridge.hepta, 708348358e4854bbc9d9db8bd04e4dc107337e72 | No 158 branch or TLS cache; existing frame adapter publishes the final full-u64 result |
| Unified fallback | src/x86_linux_vfs_dispatch.hepta, f353cd7c91e2a376de177b3787416d5c3fcfa7d2 | No 158 selector; unsupported calls return -ENOSYS |
| Default callback | arch/x86_64/disk_init_boot.S, 7dcfd793a41b2e38124c90465fe9b33c8c6fb9e6 | Calls the original frame path and returns the captured frame; it contains no TLS hardware transaction |

The old 160-byte capture contains syscall number at 112, raw RDI option
at 72 and raw RSI argument at 80. A new 158 route must bind the low 32-bit
number/option policy and preserve the full raw request identity for the
original planner. A frame address reused on each syscall is not an
incarnation or transaction identifier.

The default single-process record at system offset 79280 has only state,
exit status, terminating number and cleanup result. It cannot be reused
as a TLS task epoch. The independent task lifecycle table has TID/TGID/
PPID/active; its old 32-byte record also has no TLS cache or incarnation.
The generation publication experiment is a scheduler selection version,
not current-task identity. Their current blobs remain respectively
c114a011362f346945d28af9047864da520dcacf and
c639c07af78610ed968317b9c2261e9f227834a3. See the existing
[process-lifecycle audit](native-process-lifecycle-integration-audit.md)
for those separate ownership boundaries.

## Smallest useful live integration after qualification

The next integration should use the original objects in one real
captured-syscall path. It does not need another implementation of the
ordinary 20-word plan.

| Stage | Required concrete binding |
| --- | --- |
| Captured entry | Original native capture, live raw 160 extent, admitted CS/SS/RFLAGS, trusted GS descriptor and the actual callback |
| Current-task ownership | Either the explicitly bounded sole-process runtime contract, or a real task registry binding slot plus nonwrapping incarnation to current frame, CPU and owned TLS cache |
| Snapshot and request | Original snapshot object, exact 32-byte snapshot, request 16 copied from raw option/argument; whole roots disjoint from original frames and active stacks |
| Original plan and validation | Call the original plan and readonly validator; require full-u64 zero before a hardware attempt and bind all 20 fields |
| New hardware terminal | Exact direct call to the original new SET object, current scalar option/base and expected snapshot; preserve complete contract 8 object text and metadata |
| Completion ownership | Require this call's zero result and current APPLIED/0 receipt; commit selected cached base/index and mark this invocation consumed under the same task authority |
| Result and architectural return | Publish Linux result through the original admitted raw-frame mechanism; preserve the captured-frame return pointer and original SWAPGS/IRETQ path |

This is a proposed binding contract. None of those new 158 connections
has been inserted into the default runtime by this checkpoint.

The existing plan object is
src/disk_init_arch_prctl_plan.hepta,
blob aae2eaaa901f13f3715764a89d3a4e14744997d7. Its validator recomputes
**all 20 words** from the unchanged request and snapshot. Accepted SET
plans contain hardware_apply_pending=1. Clearing that word and then
claiming the original readonly validator still accepts the plan would
be wrong. Keep the canonical plan immutable; consumption must belong
to a separately defined current-invocation owner. That owner must be
connected to the actual successful hardware call, not accept a caller-
supplied zero outcome as proof of completion.

A terminal mismatch must not fall through to normal return or cache
publication. A precommit refusal may return a defined Linux result only
where the syscall contract maps that result. Internal stale/ownership
failures need a separate disposition. The planner's NOT_HANDLED 1 is not
a Linux errno and cannot be written directly into user RAX. Other
arch_prctl options remain a distinct dispatch gap.

The current contract 7 snapshot and contract 8 SET sections no longer
collide, but that alone is not mixed-profile admission. Runtime binding
must retain the original ordinary plan/validator object, both privileged
objects and their exact exported signatures and complete metadata/text
in both ELF representations. No ordinary gate 24 credit follows from
linking those objects.

For stack accounting, the real captured-callback debt and each added
direct call must be rederived from the integrated original image.
Sequential snapshot, plan, validation and commit peaks are not added
together. Their actual maximum, any new coordinator frame, original
return addresses and all failure paths remain subject to the unchanged
syscall policy. The standalone 65536 policy likewise remains unchanged;
no new bound is inferred from the earlier base-only component.

GET_FS/GET_GS additionally require an owned 8-byte copyout using the
existing usercopy path before their planned zero can become a syscall
success. SET task-cache reset on exec, save/restore on context switches,
exit ownership and arbitrary scheduler operation remain explicit
integration requirements.

## Verification status

Only source authoring, Git readback and static string/data checks were
performed here. The new compiler author has not run; there is no native
compiler identity, measured shape, compiled object, executed selector
clear, guest observation or new stack result. The old production locks,
old assertions, budgets and all existing qualification sources are
unchanged.

Future qualification is limited to original code, legal selector
configurations and fully allocated normal buffers. It must use an
independent GNU hardware oracle and retain the entire original text.
No fault, invalid-selector load, invalid-memory, protected-page or
modified-privileged-code execution is part of this work. Default158,
task authority and full Linux acceptance remain HOLD.
