# Actual descriptor replacement through unified HIA routing

This independent guest profile extends the existing unified VFS/staging
workload with real post-exec descriptor replacement. It composes the
qualified native dup2/dup3 adapter and unchanged graph-owner body through
the checked-subview router. The original unified guest remains available.
Full Linux acceptance remains **HOLD**.

## The new five-call sequence

All earlier preads on FD6 finish before the new sequence starts. At that
point FD6 is the last open alias of alpha's old description; FD2 refers to
the beta description. The published program executes:

| Actual syscall | Required complete RAX | Observable graph effect |
| --- | ---: | --- |
| dup3(2, 6, O_CLOEXEC) | 6 | Release the old target description, share FD2's OFD and set FD6 CLOEXEC |
| fcntl(6, F_GETFD) | 1 | Actual CPL3 confirmation that CLOEXEC is set |
| dup2(2, 6) | 6 | Replace the same OFD alias and clear FD6 CLOEXEC |
| fcntl(6, F_GETFD) | 0 | Actual CPL3 confirmation that CLOEXEC was cleared |
| close(6) | 0 | Release the new alias while FD2 remains usable |

Every call carries the same nonzero high syscall-number word as the existing
post-exec workload. The common native snapshot keeps raw160 immutable and
constructs canonical saved128; the packet constructor and staging helpers
then carry the operation through the single native VFS router.

The normal **3727-byte ELF** executes unchanged on Linux, verifies all five
return values and the existing complete-register/canary conditions, and
exits zero with the expected file contents. The separate private-tail probe
ELF is 3740 bytes. Both preserve the original 3840-byte bound. The derived
fixture uses shorter XOR32 encodings for zero arguments; the original
explicit flags restoration still runs immediately before every SYSCALL,
and all observed raw arguments, flags and RSP must remain exact.

## Independent complete-state expectations

The original Python graph model already implements replacement as operations
9 and 10. The new history calls those operations in the actual 78-call
workload order. It does not manufacture a final state by adding constants
to the old final bytes. Every state9024 before and after every routed call
is compared with that history.

Before QEMU executes, each case writes a 126,336-byte binary receipt for
the two large seek operations and all five replacement observations:
seven operations, each with complete9024 before and after bytes.
The receipt records target/source FD generations, CLOEXEC, OFD identity,
OFD generation, cursor and reference count.

The model explicitly checks the old target was its description's last
alias, that its description is released and cleared, and that the source
description receives one new reference and generation. The same-OFD dup2
changes FD6's generation and flag while preserving the source description's
reference count, generation and cursor. Closing FD6 then removes one
reference and advances the remaining shared description's generation.
Every inode and executable-pin byte stays unchanged across this sequence.
The existing large seek proof still requires full64 result4294967309.

## Native runtime observations and controls

The profile reuses the qualified raw capture, common snapshot, sealed
linking, four-stage observer and private-page hardware oracle. The new
workload has:

| Observation | Each normal PC/Q35 guest |
| --- | ---: |
| Actual high32 raw SYSCALL captures | 78 |
| Immediate saved128 guard records | 78 |
| Complete selected160 returns | 77 |
| Native unified routes | 71 |
| Native packet constructors | 71 |
| Native staging calls | 142 |
| Immediate P/I/R/O records | 284 |
| Actual file-backed exec publications | 1 |
| Post-exec calls carrying the actual CPL3 entry witness | 40 |

The reply arena remains a real4192-byte private kernel allocation, and the
actual user view always has length4096. Complete call224, arena4192,
state9024, neighbouring user-stack96 and all immediate guards are checked.
Replacement uses the provider's exact saved128/reply96/state8992 subviews;
the pin32 outside that state view must remain unchanged.

The new compiled control changes only the router's dup2 comparison constant
from33 to34. The normal router handles all prefix operations, and the
control is selected only after actual exec. It still performs the real
dup3 and first GETFD normally. At phase74, the real dup2 enters the omitted
route and returns full64 -38 instead of6. The entire state and user page
remain equal to their inputs, and the private tail still contains the
previous GETFD result1. No owner result or expected value is injected.

The oracle requires exactly three state bytes to disagree with the correct
model: FD6's primary generation at192, its mirrored generation at352, and
CLOEXEC at360. Exactly reply byte0 differs from the correct result6.
The actual CPL3 result comparison reaches its exact UD2 with all fifteen
specified GPRs; a crash without the precise native return and byte
differences is not accepted.

The existing full64-result truncation and half-page stage-out controls
remain in the new campaign. The separate private-reply load also repeats
on the newly linked kernel: both boards must produce exact vector14/error5,
CR2, the real six-qword IST frame, complete entry witness176, all fifteen
pre-fault GPRs, reply96 and immediate guards.

There are ten actual guest runs: two normal, six normally returning
semantic controls, and two precise private-access refusals.

## Build and scope

The production router bundle now contains nine objects. Packet construction
and dual-export staging add two, giving eleven borrowed-view objects,
twenty ABI records and eight relocations in this profile. Counts are
derived from the current production build receipt plus the fixed helpers.
Every object remains bound to its compiler-output hash; native prelink
and static linking use the same sealed bytes. All original native and boot
objects are sealed in the same link as well.

The only change to the earlier guest helper is an optional empty-by-default
list of additional boot control flags. The replacement workload uses that
hook to select its independently compiled router control through the same
already observed post-exec transport. The old workload and owner bodies
are preserved.

```sh
make test-guest-native-vfs-unified-replace \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/locked/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/locked/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/locked/views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/qualified/subviews \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/actual/qualified/qemu-system-x86_64 \
  NATIVE_VFS_UNIFIED_REPLACE_GUEST_OUTPUT=/tmp/unified-replace-guest
```

Local raw streams, all model states, object bindings, source/tool identities
and exact Make output are retained under
`validation/native-vfs-unified-replace-20261208/`. Local validation is not
a claim of remote CI execution or a fresh bootstrap of restored tools.

This remains the bounded single-BSP prototype with exclusive roots and
fixed mapped user-page staging. It does not implement arbitrary faultable
user copying, scheduler or signal state, per-task GS, nested interrupts,
SMP or the remaining Linux syscall families. The private-page fault is an
isolation diagnostic, not a user-copy exception-recovery mechanism.
