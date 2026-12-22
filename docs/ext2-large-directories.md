# Native ext2 lookup across complete directory pointer trees

The native HIA reader now uses its existing direct, single, double and triple
indirect mapper for directory lookup. The former `(12 + N) * B` directory
ceiling rejected directories beyond the single-indirect boundary even though
the underlying mapper already handled the later tiers. `dir_find` now admits
the full `12 + N + N*N + N*N*N` pointer-tree capacity, with `N = B / 4`.

Only that function's capacity calculation changes; the other 18 reader
functions remain byte-identical to `0243ea727819aad949ed06fde20f646dd52727d1`.
The resident importer retains the complete current reader body with its original
private-entry rename. Its machine-readable source identities and both body-byte
counts are updated together.

## Lookup behavior

The existing admission and publication rules still apply: nonindexed,
nonempty, block-aligned directories; a zero high size word; allocated and
in-range metadata/data pointers; no directory holes; valid record lengths and
names; and a complete scan before publication. A matching name near the start
does not hide a malformed record or a duplicate matching name near the end.
Every refusal preserves the complete destination buffer.

The accepted block sizes bound every capacity intermediate below `2^43`.
Directory sizes remain limited by their 32-bit size field, and the resident
image limit remains 1 GiB. This change does not enlarge those limits or the
two-file, 4,096-byte resident import slots.

## Executed qualification

The [checkpoint summary](../validation/native-ext2-large-directories-20261222/summary.json)
separates the new fixtures from the existing e2fsprogs regressions.

| Campaign | Actual result |
| --- | --- |
| New directory host | 114 native calls: 30 successes and 84 preserving refusals |
| Existing e2fsprogs parser | 476 native calls; 378,424 file bytes and 2,256 stat bytes compared |
| Existing independent indirect-file reference | 198 native calls; 192 reference spans and 3,364,728 file bytes compared |
| Existing resident VFS import/owners | 184 imports and 292 owner calls; 204 expected refusals |
| New directory device | Two PC/Q35 boots; 16 parser calls and 16,384 native sector reads |
| Existing device reader | Six PC/Q35 boots; 48 parser calls and 49,152 native sector reads |

The new host fixtures cover double-indirect directories at 1/2/4 KiB block
sizes and a 1 KiB triple-indirect directory with 65,806 uniquely allocated data
blocks. They compare complete immutable inputs, request bytes, output buffers
and canaries. Missing or unallocated metadata/data pointers, invalid final
records, duplicate names, inode allocation and size-shape failures are included.

These new fixtures are explicitly synthetic selected-structure filesystems.
They do not claim global fsck consistency or Linux execution. The device
campaign uses the 1 KiB double fixture in the unchanged four-MiB snapshot
window. Only seven pathname literals change in the existing assembly observer;
all instruction-source bytes, ABI checks, call counts and buffer windows are
retained. Both boards compare complete disk/snapshot bytes and all 2,097,152
result-buffer bytes. Triple-indirect guest execution remains unqualified.

The first resident-import regression stopped because the restored subview
compiler report bound the preceding bootstrap source. A fresh locked subview
bootstrap reproduced the required binary and the subsequent complete import
regression passed. The first failed attempt is retained separately.

## Reproduction

```sh
make test-native-ext2-large-directories \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  NATIVE_EXT2_LARGE_DIRECTORIES_OUTPUT=/unused/host-output

make test-native-ext2-large-directories-virtio \
  HEPTA_KERNEL_COMPILER_DIR=/qualified/kernel-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views-compiler \
  QEMU=/qualified/qemu-launcher QEMU_BINARY=/qualified/qemu-system-x86_64 \
  NATIVE_EXT2_LARGE_DIRECTORIES_GUEST_OUTPUT=/unused/guest-output
```

Both entrypoints require fresh output directories and reject optimized Python.
The storage workflow executes them alongside the original e2fsprogs and device
campaigns. Local execution above is separate from GitHub Actions results.

Mounted namespaces, per-read disk ownership, persistence, general process/SMP
integration and default-runtime adoption remain open. Full Linux acceptance is
**HOLD**.
