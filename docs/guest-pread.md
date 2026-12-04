# Bounded CPL3 pread guest fixture (HOLD)

The existing non-HIA x86-64 boot and syscall transition fixture exposes one
new isolated test mode. An actual CPL3 instruction enters syscall 17 with
Linux-shaped registers: fd 0 or 1, output 0x601000, count 3, offset 2. The
supervisor snapshots these arguments, runs the existing stack and return frame
admission, then calls the unchanged native HIA FD route and positional RAM
read components. The bounded registry is an explicit assembly fixture: fd 0
is read-only and maps opaque object 101 to a static HIA state; fd 1 is
write-only. The route cookie and the backing generation are distinct.

After SYSRETQ the CPL3 program itself loads a word from the output address
and then enters the existing UD2 observer. The positive case verifies
three bytes, fourth-byte canary, actual user RAX = 3 and one data call.
The write-only case verifies actual user RAX = -EBADF, all four bytes
unchanged, and zero data calls. Both cases also read back unchanged native
file state and the existing supervisor/user frame guards.

Build with the original locked HIA compiler:
`python3 -I -S -B tests/build_guest_pread.py /absolute/path/to/compiler`.
Run with `python3 -I -S -B tests/test_guest_pread.py qemu-system-x86_64`.
The isolated builder uses the same hardware-support components from the
existing syscall roundtrip and renames their exports without changing
native .text. It does not rely on inherited Make recipes whose shell dollar
escapes do not expand correctly in a clean build.

This is evidence for one staged bounded guest path. The assembly bridge still
owns hardware entry, return, synthetic FD ownership, static object binding,
and copyout to one fixed pre-mapped user buffer. It does not implement general
copy_to_user, arbitrary user buffers, VFS credential checks, FD lifecycle,
concurrency, full Linux syscall 17, or privileged-instruction HIA lowering.
Original acceptance gates remain unchanged.
