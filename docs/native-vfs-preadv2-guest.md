# Native `preadv2` / `pwritev2` in the bounded guest VFS

This qualification connects the previously standalone native adapter to actual
x86-64 syscalls **327 and 328** after a real file-backed `execve` in the
HeptaKernel guest. The HIA common dispatcher selects the v2 adapter and its
separately versioned RWF owner. The existing owner remains bound to the old
routes. The complete common bundle contains 22 objects; the packet constructor
and user staging object bring the guest bundle to the existing **24-object**
admission limit.

This extends the bounded two-inode RAM profile. It does not close full Linux
acceptance, general faultable user copying, arbitrary address spaces,
concurrent graph ownership, persistent-device semantics, or the unsupported
NOWAIT, ATOMIC, and DONTCACHE capabilities. The boot and observation bridge is
still non-HIA.

## Actual workload and independent observations

The new assembly program in
[`tests/fixtures/vfs_native_preadv2_program.inc.S`](../tests/fixtures/vfs_native_preadv2_program.inc.S)
contains 35 real syscalls after exec. A separate Python specification describes
the expected calls; it is not parsed from the assembly or used to generate it.
Each successful board run executes 73 total syscalls, including 66 calls through
the common VFS dispatcher. The suffix includes 20 v2 calls and three calls
through the retained `preadv`, `pwritev`, and `readv` routes.

The workload covers:

- R10 equal to -1 using and publishing the shared OFD cursor, with an aliased
  descriptor and a separate description observed by real `lseek` calls;
- explicit offsets preserving every FD/OFD byte;
- per-call APPEND on an ordinary descriptor and NOAPPEND on an O_APPEND
  descriptor, including current-position writes, with stored OFD flags
  unchanged;
- flags arriving in R9, all 64 raw bits preserved in the captured register
  record, and only the low 32 bits interpreted; nonzero R8 remains the ignored
  `pos_h` argument;
- invalid negative offset before FD lookup, FD and descriptor-table errors
  before flags, zero count ignoring flags, signed offset overflow before flags,
  and invalid flags before inaccessible payload or EOF;
- source-matched rejection of NOWAIT, ATOMIC, and DONTCACHE for this RAM profile;
- overlapping read buffers, positive prefix reads, a high 32-bit iovec count,
  and interleaved old vector routes after v2 scratch has been used.

The exact same 3,754-byte ELF also executes on the actual Linux host. It checks
return values, preserved argument registers, selected scattered bytes, and
shared/independent cursor values in CPL3. Its final beta file is
`XYGGYZ!\0\0\0!`. The Linux run is explicitly identified by its observed release;
it is not advertised as execution of the repository's fixed Linux source
reference.

Before reading any QEMU output, the test freezes complete expected user pages
and canonical states from an independent Python object/vector model. A second
oracle composes separately Core-compiled providers to predict the entire
private arena, including scratch stores on errors. The new RWF owner is the
same selected owner algorithm, so this scratch oracle is not an independent
reimplementation of that owner. Linux execution provides an additional
independent result and file-content observation.

Every common route produces four immediate records: native packet construction,
user stage-in, native dispatch, and user stage-out. The test compares all 224
request bytes, all 33,288 arena bytes, all 9,024 canonical state bytes, and all
4,096 user bytes, together with immediate outer guards. Both staging operations
still receive exactly 4,192 arena bytes. The retained vector children receive
exact 33,264- and 33,272-byte subviews, preserving the enlarged arena tail.
The 32-byte execution pin suffix is separately required to remain unchanged.

## Compiled implementation controls

Each control is a real HIA source mutation compiled twice with an empty PATH,
admitted by the native object gate, linked into the actual guest, and loaded
with executable-byte provenance checks. It replaces the single adapter object
under the same export; no object limit, source bound, or linker gate is raised.
The same-symbol replacement is recorded as active for the entire execution,
although this adapter is only called by the post-exec v2 workload.

| Control | Actual change | Required guest observation |
|---|---|---|
| `wrong-vector-result` | Successful read returns 3 instead of 4 | CPL3 return-value check reaches its exact UD2 site |
| `half-vector-scatter` | Successful read copies only the first 2,048 user bytes | Correct return value but four missing scattered bytes are detected in CPL3 |
| `rwf-from-r8` | Adapter reads flags from saved R8 instead of R9 | Normal `EOPNOTSUPP` return is rejected by the CPL3 program |

All three first diverge on the first successful explicit-offset v2 read.
The outer observer distinguishes incorrect return bits, incorrect user and
arena bytes, and canonical state mutation. It requires the actual exception to
be vector 6 at CPL3, with the expected RIP, RSP, selectors, and preserved
registers. A Python assertion alone does not count as detecting a compiled
implementation control.

## Reproduction

```sh
python -I -S -B tests/test_guest_native_vfs_preadv2.py \
  --compiler .toolchain/compiler/native-compiler \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --capture-compiler-dir .toolchain/syscall-capture-compiler \
  --link-views-compiler-dir .toolchain/link-views-compiler \
  --link-subviews-compiler-dir .toolchain/link-subviews-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --qemu /path/to/qemu-system-x86_64 \
  --qemu-binary /path/to/the/actual/qemu-system-x86_64 \
  --output build/native-vfs-preadv2-guest
```

When QEMU is a wrapper, `--qemu-binary` identifies the actual executable
separately. The workload runs PC and Q35 with TCG. Its isolated workspace copies
all frozen inputs, including the exact RWF-owner patch needed by the common
builder. Original files are reread after the worker returns.

The optional make include is `tools/vfs_native_preadv2_guest.mk`, providing
`test-guest-native-vfs-preadv2` and a separate output variable.

## Execution record

The first workload draft exceeded the unchanged 3,840-byte ELF limit. Its
failure was retained. Sharing the existing register checker without redundant
per-call stack adjustments reduced the final ELF to 3,754 bytes. The R9 save
slot remains separate from the existing stack canary, and all argument and
stack checks remain active.

The first complete native campaign built and linked successfully, but QEMU
could not load `bios-256k.bin` from the original wrapper's firmware path. This
run remains a failure and receives no guest execution credit. A separate
wrapper with the extracted QEMU/SeaBIOS firmware bundle is used for the final
campaign; the original wrapper and failure report are retained.

The second campaign completed both production boards and both wrong-result
control boards. It then refused an ambiguous control-source replacement: the
name `page_size` occurs in more than one local function. No half-scatter object
was compiled by that failed campaign. The control now matches the complete
`scatter_user` block, including its exact preview offset, before replacing one
constant. The three mutation sites are each required to occur exactly once.
This earlier failure remains recorded and does not receive complete-campaign
acceptance credit.

The third complete campaign passed all **eight** PC/Q35 guest runs: two
production runs and six actual control detections. The positive pair records
146 raw captures, 132 common routes, 46 vector calls, including 40 v2 calls.
All four linked bundles contain exactly 24 objects. The worker exits zero,
and both inner and outer original-input rereads pass. The complete outer
report SHA-256 is `af60981628f6ff7710f41055ff0d9bdf66b45867352f1ec321f9647a55a5d705`.

The [complete originals and archive index](../validation/native-vfs-preadv2-guest-20261209/README.md)
retain all successful evidence, the earlier incomplete campaigns, the
original over-limit draft, and the corrected Linux run. Every archived file
was reopened and checked for exact bytes, size and permission mode. Full
Linux acceptance remains **HOLD**.
