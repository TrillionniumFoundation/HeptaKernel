# Bounded actual CPL3 pwrite fixture (HOLD)

Parent #339 exact 6334e1628364372df4e8f45daceeee384e762e92. The
original pread builder, tests and HIA source are unchanged. The new isolated
boot mode executes a CPL3 store of three payload bytes and a fourth canary,
then actual x86-64 SYSCALL 18 with fd 1 (write-only) or fd 0 (read-only),
buffer 0x601000, count 3 and offset 5. The actual saved RCX and native
return-frame admission now use +8 for this fixture only; the UD2 observer
requires +10 after a CPL3 load of the source word. The initial file has
size 3, cursor 4, capacity 8 and generation 1010. On admission the existing
native FD route and native RAM-file positional write are called. The
explicit NON-HIA bridge copies only three bytes from the fixed user buffer.
The independent observer verifies actual SYSRET return value 3, source
word XYZ/canary unchanged, one data call, generation 1011, size 8, cursor
4, exact bytes abc\\0\\0XYZ and outer backing canary. On denial it verifies
-EBADF, no data call and identical original backing state. No syscall success
is synthesized by assembly.

Three separately compiled native HIA controls change only positional offset,
gap zeroing, or FD permission mask. On both PC and Q35 each is detected
by the appropriate explicit backing/route mismatch before normal return
(exit 35, not a timeout or generic trap). Mutation inputs and object hashes
are logged. The two normal cases return exit 45 with actual CPL3 observer
markers. The same compiler and original pread fixture are rerun; both
inherited pread images are byte-identical before/after and all four cases
pass. Initial pwrite r1 returned exit 35 before stack admission because
the inherited expected RCX still used +2; the original failed source/image
and serial log are retained locally. The corrected mode uses the actual
+8 return address with all original frame checks.

Run:
python3 -I -S -B tests/build_guest_pwrite.py /absolute/path/to/native-compiler
python3 -I -S -B tests/test_guest_pwrite.py qemu-system-x86_64

This is bounded guest integration, not general copy_from_user, live
descriptor ownership, arbitrary pointers, shared-writer exclusion, storage,
or a complete Linux syscall. The hardware entry and return remain explicit
NON-HIA fixtures. No production lock, HIA source, coverage row, or acceptance
gate is changed. Full Linux acceptance remains HOLD (17 gates and 422
syscall obligations).
