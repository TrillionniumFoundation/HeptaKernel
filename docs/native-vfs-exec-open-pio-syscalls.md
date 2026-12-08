# Native openat and positional I/O in one actual exec workload

The canonical openat and execution-pin positional owners now run together in
the same raw-SYSCALL guest. The complete state published by native openat is
the input to native pread64/pwrite64, including the descriptor identity,
shared open-file-description flags and execution pin. Both production HIA
sources retain their separately qualified bytes.

The [original complete campaign](../validation/native-vfs-exec-open-pio-guest-20261208/integration.md)
contains six PC/Q35 executions: two normal passes and four detected compiled
controls. Normal guests execute 142 raw captures, 16 native openat calls,
36 native positional calls and eight direct open-to-positional transitions.
The same 3734-byte user ELF executes on the Linux host with exit status zero.
Complete before/after state observations check each transition. One control
drops O_APPEND during open publication; another ignores it during positional
write. Each must reach the exact user comparison fault after the first
attributable disagreement, rather than count an arbitrary crash as detection.

The active link removes the old standalone positional and open-install
backends. Execve retains its own pathname resolver. The new Make target and
the existing positional-I/O workflow run this composition as an additional
required campaign:

```sh
make test-guest-native-vfs-exec-open-pio-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64
```

The output directory must be fresh; set
`NATIVE_VFS_EXEC_OPEN_PIO_GUEST_OUTPUT` for a repeated campaign. Native source,
linked text, guest ELF, emulator, raw frames and complete state streams are
bound in the report. The integration rerun and its original artifacts are
recorded in `validation/native-integration-session-20261208/`.

After adopting the sequential v2 closure, the positional object's internal
helper text changes. A fresh invocation of this Make target again passes all
six runs, with the same 142 normal raw captures and eight state handoffs.
`validation/native-vfs-exec-open-pio-v2-20261208/` retains that complete run and
its new positional object identity. It does not relabel the original report.

This is the existing eight-descriptor, two-RAM-file, exclusive-owner profile
with a fixed mapped 4096-byte user window. Sequential I/O in this particular
ELF still uses the earlier coordination path. Packet construction, outer
dispatch and observation retain assembly. General user-copy faults, shared
kernel concurrency and full Linux acceptance remain open.
