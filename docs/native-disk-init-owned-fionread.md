# Owned-page FIONREAD in the disk-init runtime

The native HIA frame caller routes x86-64 syscall 16 through the existing
`vfs_fionread_syscalls` owner and adds output transport for the authenticated
initial and anonymous user pages. The owner computes the four-byte FIONREAD
value; the caller owns private request normalization, complete output admission,
and the final transfer. The overall Linux replacement gate remains **HOLD**.

## Preserved owner contract

The ordinary provider retains the complete body of
`src/x86_vfs_fionread_syscalls.hepta`; only its linking profile/export declaration
is adapted. The runtime requires its entire native object to match the
existing FIONREAD provider before deduplication. Its three roots remain exactly
128, 4,096 and 8,992 bytes. The 32-byte execution-pin tail is outside the state
loan.

The owner admits the low 32-bit fd, checks the selected descriptor and live
reference, validates the canonical descriptor/OFD/inode graph, and then checks
the low 32-bit command. All three descriptor access modes allow FIONREAD. The
caller does not add scalar read admission, mode restrictions or pin checks.

The four output bytes are little-endian `(size - cursor) mod 2^32`, interpreted
as signed32 by the user ABI. A cursor beyond EOF can therefore produce a
negative value; large cursors retain their truncation behavior. No descriptor,
OFD cursor, flags, inode contents or canonical generation is changed.

Unsupported commands retain this owner's `-95` result. The separately published
pinned Linux 7.3.4 regular-file reference observes `-25` for unknown ioctl
commands. This is an explicit existing profile difference, not a parity claim.

The provider retains its internal unsupported-command sentinel `-95`. After
restoring the private request, the outer ioctl caller translates only that
sentinel to `-25` (ENOTTY), then applies the existing full-width errno sign
extension. Other provider errors and all RWF error paths remain unchanged.
Descriptor and graph validation still precede command rejection, and an
unsupported command reaches neither output planning nor transfer.

The pinned Linux regular-file reference observes `-25` for the selected unknown
commands. Linux maps its own ENOIOCTLCMD sentinel to ENOTTY; it does not generally
translate EOPNOTSUPP. This adapter's translation is specific to the retained
FIONREAD provider. Other Linux-supported ioctls remain unimplemented.

## Complete four-byte output admission

The caller captures the original register packet, normalizes only the private
syscall number to 16 and pointer to the owner's fixed staging address, and calls
the original owner. It restores both full-width values before any output plan.
The saved packet and the 136-byte private request remain the original values
with a zero copied-count suffix. Owner errors precede pointer admission.

For a legacy pointer, all four bytes must fit inside `[0x600000, 0x601000)`.
The last complete start is `0x600ffc`; starts at the next three bytes return
EFAULT without a user write. Other starts are submitted as full 64-bit pointers
to the existing owned-page planner. High pointer bits are never truncated.

The owned request has direction `to_user` and count 4. A successful plan with
permitted prefix 0, 1, 2 or 3 returns EFAULT **without calling the physical-copy
terminal**. A prefix larger than 4 is an internal consistency failure. Only a
complete four-byte plan reaches the terminal, whose return must also be 4.
Thus permission/mapping refusal does not publish a partial integer. The stage
tail beyond the first four bytes remains unchanged.

This relies on the existing exclusive single-BSP, stable resident ownership
and mapping contract. It does not introduce general page-fault recovery or
SMP synchronization. A complete four-byte output can span two noncontiguous
physical pages. The legacy, initial and anonymous virtual windows are far
apart, so no four-byte interval crosses between those classes; each window's
actual leaf permissions and endpoint bounds remain authoritative.

## Qualification entry points and observation limits

`tests/test_disk_init_owned_fionread_frame.py` links the actual compiled HIA
caller with the exact native FIONREAD owner. Only the planner and physical-copy
imports are bounded ordinary-array doubles. It checks full raw/user/context
roots and guards, original register capture, provider-before-pointer ordering,
low32 aliases, signed32 boundaries, opaque pin bytes, malformed graph refusals,
incomplete plans, and inconsistent terminal responses. This host entry point
does not execute privileges.

`tests/test_disk_init_owned_fionread_runtime.py` defines four ordinary disk
workloads for each of PC and Q35 using one frozen runtime image. The independent
Python oracle derives canonical state, ownership, physical frames and bytes
from disk inputs and syscall history. The observer reads user/anonymous pages,
original register records, canonical state and private scratch. It never writes
guest memory or supplies expected results to the kernel.

The outer context extent observed is 122,880 bytes; the report field is
`outer_context_bytes_observed`. The additional 40,960-byte vector/RWF scratch
suffix is compared as a complete block. The original roots are checked by the
shared observer separately. These numbers must not be conflated with one
122,880-byte comparison. Per-call output snapshots and returned registers are
observed; canonical kernel state is compared at the final observation, not
claimed to be independently snapshotted after every syscall.

The ordinary integrated entry points are:

```
make disk-init-runtime
make test-disk-init-owned-fionread-caller
make test-disk-init-owned-fionread-runtime
```

`--prepare-only` validates independent workload/oracle construction without a
guest. `--smoke` is explicitly development-only and never sets suite runtime
qualification. Compilation, provider binding and reference Linux runs alone
also do not qualify the HIA owned-page transport.

Fresh qualification of this frozen functional candidate has now completed:
279 focused native caller cases and eight focused PC/Q35 boots pass. Including
retained suites rerun on the same changed caller and exact image, the completed
campaign has 3,317 native caller cases and 56 boots with 1,692 completed syscall
returns. The [qualification summary](../validation/owned-fionread-runtime-summary/README.md)
records the exact image, per-suite counts and report hashes, preserved provider
objects, static stack proof, observation limits, and remaining Linux gaps.
These finite results leave the full Linux replacement gate at **HOLD**.

## ENOTTY reconstruction and qualification

The ENOTTY source was reconstructed from the published ELF79 predecessor after
an execution-environment reset. The generated HIA and strict ABI binding are
compared with the retained historical source hashes. Newly reconstructed
controls and orchestration require a fresh build and execution campaign; prior
lost-runtime results are not credited to the reconstructed files. The Make and
workflow entry points now resolve authoritative component-report roles after
the runtime dependency completes, so coordinator nesting does not invalidate
host-test paths. These orchestration files are included before the fresh build.

Fresh reconstruction qualification completed: 963 native caller executions,
16 PC/Q35 boots and 520 completed returns. The focused eight boots observe 52
full-width ENOTTY and 60 EFAULT returns; the retained RWF eight boots preserve
ten `-95` results. All 359 published runtime inputs, including the repaired
Make entry points, match this freshly tested candidate. The
[ENOTTY qualification summary](../validation/owned-ioctl-enotty-runtime-summary/README.md)
records exact image/report identities, preserved objects, independent review
scope and separate raw evidence preservation. Full Linux acceptance remains
**HOLD**.
