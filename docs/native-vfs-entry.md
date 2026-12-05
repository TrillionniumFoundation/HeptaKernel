# Native HIA initial entry for live VFS user programs

The open-existing, positional-I/O and lseek guests can now run through both
native HIA SYSCALL-MSR setup and native HIA initial CPL3 entry. Their original
user instruction sequences, Linux raw-syscall comparisons and full-state
observers execute unchanged.

The native entry calls `src/x86_iret_user.hepta` from the supervisor stack.
HIA validates and constructs the initial hardware frame and executes IRETQ
to the provisioned code at `0x400000`, selector `0x43`, flags `0x202`, stack
`0x602000`, selector `0x3b`. Each user program supplies its own system-call
number, argument registers and preserved-register canaries. No syscall
argument depends on a register value left by the initial native terminal.

The builder option `--native-entry-compiler-dir` validates the separate
kernel-profile compiler lock and adds the original native objects for
`x86_syscall_setup.hepta` and `x86_iret_user.hepta`. Symbol renaming does not
change their text bytes. Existing invocations without this option preserve
the original fixture profile.

```sh
make test-guest-native-vfs-entry \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  QEMU=qemu-system-x86_64
```

Use a new `NATIVE_VFS_ENTRY_OUTPUT` directory for a repeat campaign. The gate
retains the original builder, Linux-oracle and guest-oracle reports together
with the complete serial logs and CPU traces.

## Executed behavior

The complete existing suites exercise 77 open/dup/read/write/close operations,
94 positional/sequential-I/O operations, and 53 mixed operations including
28 lseek calls in their positive user programs. All original behavioral
mutations still have to be detected. Each image binds every native object's
text to the ELF64 and QEMU Multiboot containers. Independent live MSR
readbacks verify STAR, FMASK, LSTAR and EFER before initial user entry.

The additional dependency controls run against the actual lseek user program:

- A missing mandatory RFLAGS bit traps at the exact native guard in CPL0
  before any VFS syscall is admitted.
- Removing the original native IRET instruction traps at its terminal
  sentinel before user entry.
- Removing the mandatory-bit guard permits the malformed frame to execute
  all 53 syscalls. The unchanged refusal oracle rejects this incorrect entry;
  complete user execution proves the mutation is observable.

The boot object has no IRET instruction and its initial-user region has no
SYSRET instruction. Its assembly WRMSR count is one, for the early 32-bit
mode transition. Two assembly SYSRET sites remain in the generic and VFS
syscall return code. The pinned compiler's admitted privileged operations
include the typed initial IRET terminal; they do not provide a typed
SYSRET or general SYSCALL-entry terminal. These remaining transports are
therefore explicit implementation work. Full Linux acceptance remains HOLD.
