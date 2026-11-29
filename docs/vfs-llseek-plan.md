# Native signed-offset regular-file seek planner

`src/vfs_llseek_plan.hepta` implements the single-owner numeric decisions of
Linux 7.3.4's generic signed-offset seek helper. It does not dispatch a syscall
or mutate an open file. A caller supplies one coherent snapshot of its file
position, maximum position and EOF for the duration of the call.

- Request: five 64-bit little-endian words, in order: whence (canonical
  unsigned value), signed offset bits, old position, maximum position, EOF.
  Position, maximum and EOF must be representable nonnegative signed words.
- Reply: three 64-bit little-endian words: signed errno (0, -EINVAL, -ENXIO),
  resulting position (the old value on a semantic failure), and a 0/1
  replacement flag. The flag is 1 precisely on an accepted change of position.
- HIA return: 0 for a decoded request (including a Linux errno), 1 for a
  reply shorter than 24 bytes (no writes), and 2 for a malformed request
  (a cleared 24-byte reply). The request must be exactly 40 bytes.
  Bytes beyond the reply prefix and the third ABI argument are untouched.

SEEK_CUR with zero offset reports the current position without requesting an
update, even if that position exceeds the supplied maximum; ordinary position
updates then apply the nonnegative inclusive bound. SEEK_DATA treats the whole
file before EOF as data, and SEEK_HOLE returns the virtual EOF hole. Both reject
negative offsets and offsets at or beyond EOF with ENXIO before the position bound
is applied. Relative arithmetic uses two's-complement wrapping before the range
check, which rejects positive overflow for a nonnegative base in this signed
profile. A whence outside 0 through 4 is rejected before the generic helper, as
in the valid-descriptor Linux syscall path.

Not included: obtaining or locking a live file, permission and mode checks,
cookie handling, unsigned-offset files, filesystem-specific sparse extents,
32-bit syscall conversion, user pointers and full Linux closure.

## Reproduce on x86-64 Linux

```sh
mkdir -p build
curl --fail --location \
  https://raw.githubusercontent.com/gregkh/linux/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c \
  --output build/linux-read_write.c
python3 -B tests/test_vfs_llseek_plan.py --compiler /absolute/path/to/native-compiler \
  --linux-source build/linux-read_write.c
```

The test pins the complete upstream C file by SHA-256 and Git object identity,
compiles the upstream helper bodies with minimal file structures and no lock
effects, then compares the native HIA object with that reference and an
independent integer model. It compares two native builds byte-for-byte,
checks no undefined symbols, verifies the linked and emitted machine text
match, and exercises unaligned inputs, reply canaries and malformed wire
cases. Its native host call uses the same buffer ABI as the injected object.
The oracle's file model is not a VFS instance and makes no concurrency claim.

The Dot Linux run passed 42,192 differential calls (including a sequential
caller-state replay) plus protocol controls. The deterministic object SHA-256
was `4087140bcbcc39678b4bd9be40d01eaaada11008fef9d194916373a43655e174`
(7,842 .text bytes). This independent target does not alter the existing
whole-kernel acceptance gates.
