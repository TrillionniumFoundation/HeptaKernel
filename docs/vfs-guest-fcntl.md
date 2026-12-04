# Native HIA fcntl in an actual CPL3 syscall history

The isolated x86-64 guest fixture connects `src/vfs_fd_fcntl.hepta` to real
user-mode syscall 72. A 34-call user program exercises descriptor flags,
lowest-free duplication, shared file cursors, descriptor close and reuse.
Native HIA performs the descriptor and file operations. The architecture
adapter provides the existing QEMU privilege transitions and fixed memory
bindings.

## Executed history

The initial four-row table has live descriptors 0 and 3, backed by distinct
native RAM files containing `abc` and `UV`. Descriptor 0 initially has
`FD_CLOEXEC`; descriptors 1 and 2 are vacant with deliberately stale flag
sidecars. The guest executes the following operations through actual
`SYSCALL` and `SYSRETQ` instructions:

- `F_GETFD` and `F_SETFD`, including ignored flag bits and nonzero high halves
  of all three input registers.
- `F_DUPFD` selecting slot 1 and clearing its descriptor flags, followed by
  `F_DUPFD_CLOEXEC` selecting slot 2 and setting its flag. Source flags remain
  unchanged, and changes to an alias's flags stay local to that descriptor.
- Full-table `EMFILE`, unknown-command `EINVAL`, invalid-source `EBADF` with
  an unknown command, and out-of-range or negative duplicate minima.
- Reads through descriptors 1 and 2 returning `a` then `b` from one shared
  native RAM-file cursor.
- Legacy HIA close of descriptor 1, which advances the descriptor generation
  while leaving the old sidecar intact. A subsequent `F_GETFD` returns
  `EBADF`. Native `F_DUPFD_CLOEXEC` reuses the vacant descriptor and replaces
  both its generation tag and flags; its next read returns `c`.
- Source EOF, an independent read returning `U`, another close and repeated
  close returning `EBADF`, plus an unsupported syscall returning `ENOSYS`.

The final observer compares all 192 descriptor/sidecar bytes against an
independent expected state, checks both RAM-file generations and cursors,
verifies unchanged file data and surrounding canaries, and validates the
actual CPL3 exception frame on the installed TSS supervisor stack.

## Register and stack discipline

The dedicated entry starts with an exchange of RSP and a supervisor-owned
stack-pointer word. It captures every user general register before using
those registers as scratch. Original native HIA stack and return-frame
admission functions check the captured user stack and hardware RCX/R11
against the expected return site. The bridge restores all general registers
except the syscall result RAX and the architectural RCX/R11 clobbers.

After every return, user-mode instructions check RBX, RBP, RDI, RSI, RDX,
R8, R9, R10 and R12–R15, as well as RSP and a user-stack canary. A separate
bridge mutation omits R12 restoration and must reach the user failure UD2
after the first call. The history uses a single owner with interrupts masked
inside the syscall; per-CPU stacks, NMI/reentry safety, general user-copy and
SMP synchronization remain separate implementation work.

## Independent validation

Build and execute with the pinned compiler and an x86 QEMU:

```sh
python3 -I -S -B tests/build_guest_fcntl.py /absolute/path/to/native-compiler
python3 -I -S -B tests/test_guest_fcntl.py /absolute/path/to/qemu-system-x86_64
```

The builder reproduces each native object twice with an empty PATH, checks
for undefined symbols, and verifies that symbol renaming preserves `.text`.
It binds the complete text of all 23 HIA objects to the final ELF and to its
Multiboot wrapper. It also checks all 34 exact syscall instruction sites,
their adjacent return labels and the two actual UD2 observer instructions.

The Linux reference uses raw x86-64 syscalls in a private, initially unused
descriptor range 32–35. Temporarily setting the soft descriptor limit to 36
provides an independent four-slot allocation oracle. It checks the same
34-call history, including high-half narrowing, exact errno, flags and
shared cursor bytes, then restores the limit and closes its descriptors.

Each image runs on both QEMU PC and Q35. The positive image must exit 45
after 34 admitted frames and a CPL3 UD2 at the exact copied success address.
Six deliberately incorrect images must exit 35 at the copied user failure
address:

| Mutation | First failing call count | Observation |
| --- | ---: | --- |
| Clear the CLOEXEC duplicate flag | 10 | User sees the wrong `F_GETFD` result |
| Omit the new sidecar generation tag | 7 | Native source admission refuses the stale lifetime |
| Return EINVAL instead of EBADF | 18 | User detects wrong invalid-source precedence |
| Skip the lowest free slot | 6 | User detects the wrong duplicate descriptor |
| Leave the shared file cursor unchanged | 22 | Second alias returns the wrong byte |
| Omit R12 restoration | 1 | User detects register corruption |

QEMU interrupt traces independently require exactly one CPL3 #UD at the
expected address. A timeout, crash, unrelated exception or serial-only
success marker cannot satisfy the check. Build manifests, image hashes,
the Linux history, per-run serial logs and traces are retained under
`build/guest-fcntl-*`.

This adds a real user-mode composition path for the bounded HIA descriptor
implementation. The bootstrap, privileged entry/return and fixed one-byte
user copy remain explicit GNU assembly. General `fcntl`, `execve` handling
of CLOEXEC, process-owned descriptor authority and complete Linux ABI
compatibility remain open; the full acceptance target stays `HOLD`.
