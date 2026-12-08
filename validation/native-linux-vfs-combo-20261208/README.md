# Common snapshot and linked I/O: actual same-guest qualification

The actual `test-guest-native-linux-vfs-combo` Make target completed with
**PASS**, exit code 0. PC and Q35 each executed 71 real SYSCALL captures with
nonzero high RAX words, 70 complete selected returns, one actual file exec,
19 HIA request copies and 19 native Linux-number/linked-provider I/O calls.
All 71 snapshots have immediate before/after saved128 canary observations;
all 19 I/O calls have immediate working-request guards, including their final
calls. The terminating exit has an unchanged raw160 and complete 9024-byte
final state, without a fabricated return.

All actual saved128 numbers are canonical before the restored full-width
outer dispatcher. The HIA working copy is distinct from original raw160 and
saved128. Its subsequent Linux I/O normalization is idempotent and preserves
all 128 bytes. Complete user4096 and state9024 effects match the independent
history. The same **3839-byte ELF** executes on Linux; its raw preparatory
calls also carry nonzero high32 and final file contents/exit status agree.

| Scenario | PC | Q35 | Required difference |
| --- | ---: | ---: | --- |
| Normal | 71 captures / 19 copy+I/O | 71 / 19 | All full-frame/user/state oracles equal |
| Common entry preserves high32 after exec | 39 captures / 3 copy+I/O | 39 / 3 | First suffix F_GETFD returns full64 `-38` instead of `-9`; exact CPL3 UD2 |
| HIA copy clears R10 after exec | 48 captures / 4 copy+I/O | 48 / 4 | First suffix pread reads four wrong bytes from offset zero; exact CPL3 UD2 |

Each compiled error returns normally and completes a real exec before the
specified divergence. Six guest runs are counted. Skipping the second
normalization of an already canonical number is not counted as a negative
control.

The normal static link binds 39 Core objects, three assembly transport/observer
objects and five borrowed-view objects. Both groups are fully sealed Linux
memfds in the same link invocation. Borrowed-view native admission and static
linking share those exact objects, and complete native text permits only
declared imported-call rel32 changes. The report freezes 197 source inputs,
including all locally imported build/observer helpers.

`guest-r2-artifacts.tar.xz` contains every regular file in the actual Make
output directory: isolated workspace, source derivations, native objects and
libraries, complete linked images, raw frames/state/copy/guard streams, QEMU
traces/logs, Linux comparison and reports. All **1,630** members were reread
and checked against `artifact-index.json.gz`. The archive is **1,749,332 bytes**.
`report.json.gz` is the exact final report; `summary.json` has compact counts
and identities.

| Artifact | SHA-256 |
| --- | --- |
| Complete archive | `6f72d072c3846e1d777c1a89949a11ea8d5f9763c4c8bdc11725140492bbaee8` |
| Uncompressed final report | `78508c4d9c5bcaaa9977368a6097f194169bc3319c8fe2ffc394ac8659fbf499` |
| Actual guest/Linux ELF | `97a2d0639a74a79c7692c1e6ab8bd4ab751c9e9fc3bcf005a4fbd4511c9a6f50` |

The first construction correctly refused a 3903-byte ELF under the existing
3840-byte admission bound. `history/` preserves that rejected report and
exact ELF/assembly; r2 uses a shorter balanced high-number instruction
sequence and retains all user flags/stack/register/canary checks. The history
is not added to the final qualification counts.

```sh
make test-guest-native-linux-vfs-combo \
  HEPTA_COMPILER=/tmp/heptakernel-tools/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/tmp/heptakernel-tools/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/tmp/heptakernel-tools/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/tmp/heptakernel-tools/views \
  QEMU=/tmp/heptakernel-runtime/qemu-system-x86_64 \
  QEMU_BINARY=/tmp/heptakernel-runtime/root/usr/bin/qemu-system-x86_64 \
  NATIVE_LINUX_VFS_COMBO_GUEST_OUTPUT=/tmp/heptakernel-linux-combo-build/guest-r2
```

The output directory must be new. These are fresh local executions with
restored hash-verified locked artifacts, not a claim of a new bootstrap or
remote CI success. No original profile, compiler lock or native owner body
is changed. General faultable user copy, scheduling, signals, SMP, nested
IRQ/NMI and full Linux acceptance remain **HOLD**.
