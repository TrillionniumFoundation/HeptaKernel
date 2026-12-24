# Linux statx copied-value projections and request mask (v1)

Three independent native HIA value entries from original Linux `fs/stat.c`
at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This is distinct
from existing file-stat/fstat/newfstatat paths. No path/FD/filesystem/device
access, real identity lookup or mapping, namespace, permission, user pointer,
usercopy, live syscall or default dispatch is implemented.

| Export | Exact input bytes | Exact output bytes |
|---|---:|---:|
| native_linux_statx_lp64_values_v1 | 200 (192-byte native kstat + 8 explicit mapped ID bytes) | 256 |
| native_linux_statx_ilp32_values_v1 | 180 (172-byte native kstat + 8 explicit mapped ID bytes) | 256 |
| native_linux_statx_request_values_v1 | 8 (flags u32, request mask u32) | 4 sanitized request mask |

The projection requires a supplied immutable native kstat value, followed by
two explicit already-mapped numeric UID/GID u32 words. Raw kuid/kgid fields
within kstat are **not** interpreted as mapped IDs; changing only their raw
bits with identical supplied mapped words leaves the output unchanged.
The C reference keeps original cp_statx logic, with a clearly limited
local adapter for from_kuid_munged/from_kgid_munged returning these caller
supplied numeric values. No identity or namespace mapping is inferred,
implemented or qualified.

Native LP64 and i386 kstat sizes and fields/offsets are actual C-asserted;
statx output is the same exact 256-byte ABI on both targets. The original
cp_statx masks out internal STATX_CHANGE_COOKIE from result_mask and
STATX_ATTR_CHANGE_MONOTONIC from attributes, but preserves attributes_mask,
including its high bit. Device numbers are only supplied u32 values;
original MAJOR/MINOR bit splitting is applied (12 major, 20 minor bits).
Timestamps assign signed64 seconds and narrow original nsec to u32 without
validation, so noncanonical supplied bits are not normalized. Original
memset makes all spare and timestamp reserved bytes zero; all actual
alignment and atomic-write fields are retained in precisely original order.

The separate pure request adapter covers only the initial original
do_statx/do_statx_fd guard: reserved mask bit0x80000000 is rejected, both
AT_STATX_SYNC_TYPE bits together are rejected, and otherwise the internal
CHANGE_COOKIE is removed from the supplied request mask. It does not cover
later VFS flags validation, lookup, file existence, permissions, request
execution or returned result mask.

Wrong exact buffer lengths or these two request-domain refusals return
unsigned -22 with no output write. Value projection accepts all supplied
bits within the fixed layout. The local output initialization is not
a claim of real usercopy fault atomicity.

## Actual qualification

Original C function copied unchanged except the explicit local mapped-value
and local byte-copy adapters. Complete original struct definitions and the
device/mask constants are locked; C asserts native and wire offsets.
Independent Python byte-model plus actual original GCC LP64 -O0/-O2,
and genuine actual GCC -m32 -O0/-O2 static ELF32 original C witnesses
executed under signed-and-SHA-verified QEMU i386 10.0.13. Direct host
ELF32 launch fails errno8, so physical i386 hardware is not qualified.
Changing one expected byte makes the actual original ELF32 witness
exit2. The freestanding witness only terminates an ordinary process by
test status, never calls statx or accesses identity/FS.

Each genuine HIA cold build matches 5,610 groups: 1,802 LP64 projections,
1,772 ILP32 projections, 2,036 request cases (1,312 rejected) with both
widths checking the request corpus. Original LP64 per optimization runs
3,838, original ILP32 per optimization 3,808. 18 buffer-shape guards and
five compilable mutants detect cookie leak, attributes leak, raw rather than
mapped ID, device major split width and reserved request guard. Two
independent cold directories reproduce byte-identical receipt.
The author-time byte helpers come from the unchanged already published
exact HIA time-ABI source.

```sh
python3 tools/author_linux_statx_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/statx-values.hepta
cmp src/linux_statx_values_v1.hepta /tmp/statx-values.hepta
python3 tests/test_linux_statx_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/statx-qualification
```

Actual receipt: `compatibility/linux-statx-values-v1-local-receipt.json`.
