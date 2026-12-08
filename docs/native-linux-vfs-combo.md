# Common Linux entry and native linked I/O in the same guest

This independent profile executes the already qualified common raw-frame
snapshot, HIA request copy and four-object Linux I/O entry in one real
file-exec workload. It closes the gap between the earlier separate guest
proofs. It adds no syscall implementation, changes no owner body or compiler
lock, and keeps full Linux acceptance **HOLD**.

## One concrete execution chain

Every actual SYSCALL carries a nonzero high RAX word. The initial program
uses `0x13579bdf`; the published ELF uses `0x80000000`. The raw160 frame keeps
those bits. `native_linux_vfs_entry_snapshot` constructs canonical saved128
directly, retaining the complete raw input and its entry bindings. The outer
assembly dispatcher uses its original full-width comparisons again; no
assembly low32 family routing is needed in this profile.

For read/write/pread64/pwrite64, the same callback calls
`native_vfs_request_copy` to produce a separate guarded 128-byte working
request. `native_linux_vfs_io_dispatch` receives that copy, applies its
existing Linux-number normalization, and calls the existing strict router
and sequential or positional owner. Canonical input makes this second
normalization idempotent: all 128 bytes remain equal. This property is
checked on every actual invocation rather than claimed as extra number
coverage.

The other existing families receive canonical saved128 as well. The
file-backed exec publisher and unchanged return constructor retain their
original roles. Complete result RAX is supplied separately and remains
64-bit; RCX/R11 follow the selected RIP/flags. Exit has a final original-raw
and full-state record without a fabricated selected return.

## Actual campaign

| Observation | Each normal board |
| --- | ---: |
| Hardware raw SYSCALL captures, all with high32 RAX | 71 |
| Immediate saved128 before/after canary records | 71 |
| Complete selected160 returns | 70 |
| Actual HIA request-copy calls | 19 |
| Actual Linux-number/strict-router/provider I/O calls | 19 |
| Immediate working-request guards, including final I/O | 19 |
| Real file-backed exec publications | 1 |
| Post-exec syscalls exposing the same actual CPL3 entry witness | 33 |

PC and Q35 both pass. The normal workload observes the existing calls
`0, 1, 3, 8, 17, 18, 32, 59, 60, 72, 77, 257`. It exercises the same bounded
FD/OFD/inode state, append and positional behavior, exec pin, failed execs,
native scalar and lifecycle owners as the earlier linked-I/O workload.

The raw capture stream checks complete original160, canonical saved128,
constructor request, post-operation saved128 and selected160 bytes. The copy
stream checks complete saved source and the 144-byte guarded destination
before/after copying. The I/O stream checks the complete request, 4096 user
bytes and 9024 state bytes before/after each native call, against the
independent Python history. Snapshot and I/O guards are observed immediately
on both sides of each call, including their final calls. All observations
retain the original GS, stack, real publication and user register checks.

The identical **3839-byte ELF** runs on Linux, exits zero and produces the
expected final alpha/beta contents. Its preparatory raw calls also use the
nonzero prefix high word. The original payload limit remains 3840 bytes.
The first construction was 3903 bytes and correctly failed that limit;
the final program uses balanced `PUSH imm8; POP RAX; BTS 63,RAX` for positive
call numbers below 128. The existing `exec_flags` restores exact flags before
SYSCALL, and the balanced stack use stays above the unchanged argument
scratch/canary region. The 257 case retains `MOVABS`. Actual raw RSP, flags,
all arguments and saved registers are checked after this encoding change.

## Two compiled controls with precise differences

The common-entry control retains the original high32 only for the published
ELF. All prefix operations and the actual exec publication complete. Its
first F_GETFD reaches the unchanged full-width dispatcher with
`0x8000000000000048` and returns complete 64-bit `-38` instead of `-9`.
The compiled adapter returns zero normally; the observer requires the exact
saved-number and result difference, intact raw frame/canaries and complete
selected frame. The actual CPL3 comparison reaches `exec_bad` with the
specified UD2 vector, selectors, RIP/RSP and all fifteen GPRs.

The copy control clears the low byte of copied R10 only after real exec.
The first post-exec pread consequently reads the ELF header from offset zero
instead of the requested offset. The native copy and I/O calls return
normally. The complete state/user oracle requires the exact four-byte data
difference at call 48; the real ELF subsequently reaches its exact CPL3 UD2.
Original raw160 and canonical saved128 remain intact.

Both controls run on both boards, producing six total guest executions.
Skipping I/O normalization on already canonical input would be behaviorally
equivalent and is deliberately not counted as a detected negative control.

## Object binding, reproduction and limits

The normal guest has 39 ordinary Core objects plus five borrowed-view objects
(the four-object Linux I/O bundle and HIA request copy). Borrowed-view native
admission and static linking consume the same fully sealed Linux memfd bytes,
bound to every compiler-output hash. The 39 Core objects and three assembly
transport/observer objects are separately sealed in that same static-link
invocation. Complete native text is checked; only declared call rel32
operands may differ in the imported-call objects. All original object files,
frozen repository sources and compiler/emulator identities are reread.

```sh
make test-guest-native-linux-vfs-combo \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/locked/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/locked/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/locked/views \
  QEMU=/path/to/qualified/qemu-system-x86_64 \
  QEMU_BINARY=/path/to/actual/qualified/qemu-system-x86_64 \
  NATIVE_LINUX_VFS_COMBO_GUEST_OUTPUT=/tmp/linux-vfs-combo
```

The earlier common-entry and I/O-only profiles remain unchanged. The new
test derives its fixture only in an isolated workspace. Local evidence in
`validation/native-linux-vfs-combo-20261208/` identifies the actual Make run,
all raw streams and object bindings; it uses restored, lock-verified tools,
not a newly claimed bootstrap or remote CI result. The original raw/file-exec
guard remains enforced outside this explicit profile.

A fresh integrated Make replay also passed all six guests. The normal PC
and Q35 pair produced 142 raw captures with nonzero RAX high words, 38 HIA
request copies and 38 cross-object I/O calls. The
[integrated receipt](../validation/native-linux-vfs-combo-20261208/integrated-receipt.json)
binds the current source inputs and original report; all 1831 members of its
[complete evidence archive](../validation/native-linux-vfs-combo-20261208/integrated-originals.tar.xz)
were reread and hashed. This replay confirms the same bounded composition and
is not additional syscall coverage.

The composition remains single-BSP with explicit assembly orchestration,
fixed mapped user storage and exclusive ownership. It does not qualify
arbitrary faultable user copying, scheduler or signal state, per-task GS,
nested IRQ/NMI, SMP or the remaining Linux syscall families.
