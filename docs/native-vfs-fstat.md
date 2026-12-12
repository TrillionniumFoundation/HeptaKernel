# Native fstat for the resident file namespace

`src/x86_vfs_fstat.hepta` implements x86-64 syscall 5 for the two private
resident regular files used by the disk-init runtime. The native owner
resolves an FD through its open-file description to the canonical inode and
publishes the Linux x86-64 144-byte `struct stat`. It neither changes a shared
file position nor stages the whole user page.

This is a bounded resident-filesystem implementation. It does not preserve
the original ext2 inode's metadata or qualify general mounted filesystems,
timestamps, permissions, pathname `stat`, `statx`, faultable copies, or a
whole-Linux syscall obligation. Full Linux acceptance remains **HOLD**.

## Native boundary

The standalone link-views module exports:

~~~text
native_vfs_fstat(saved:readbuf, user:mutbuf, state:readbuf) -> u64
~~~

The roots are exactly 128, 4096, and 9024 bytes. The saved-register layout is
the existing native capture snapshot. RAX is at byte 0, RDI at byte 24, and
RSI at byte 32. The owner uses the low 32 bits of RAX and RDI, matching the
runtime's syscall-number and unsigned-FD policy. Only the complete interval
`[RSI, RSI + 144)` inside the mapped `[0x600000, 0x601000)` user window is
admitted. The last valid output address is `0x600f70`.

Validation proceeds through exact root sizes, syscall number, descriptor
range and local consistency, live descriptor, whole canonical graph,
execution pin, absence of an active executable writer, and output interval.
All metadata is read before the first output byte is written. A failure
preserves every byte of every root; a success changes exactly the 144 output
bytes and leaves the request and entire canonical state untouched.

| Condition | Full-width native return |
| --- | ---: |
| Successful metadata publication | 0 |
| Incorrect root sizes | -22 (`EINVAL`) |
| Unsupported syscall number | -38 (`ENOSYS`) |
| Absent or out-of-range descriptor | -9 (`EBADF`) |
| Invalid canonical graph, pin, or active-writer invariant | -5 (`EIO`) |
| Valid descriptor with output outside the mapped window | -14 (`EFAULT`) |

The canonical helper bodies come from the existing `vfs_open_owner.hepta`
and `vfs_exec_image.hepta`. `tests/vfs_fstat_support.py` checks their complete
adapted bytes: names have the `fstat_` prefix, state parameters become
`readbuf`, and raw-pointer helper effects become `read,trap`. Their
predicates and control flow stay unchanged. All helper state roots are
immutable, including the 32-byte execution pin.

## Resident metadata policy

The resident namespace has no mount allocator, metadata clock, ownership
changes, hard-link creation, or mode changes. Its metadata is therefore
explicit and deterministic. These values describe the private resident
copies, independently of metadata in the disk snapshot.

| Offset | Width | Field | Value |
| ---: | ---: | --- | --- |
| 0 | 8 | `st_dev` | Resident device 1 |
| 8 | 8 | `st_ino` | Canonical inode identity 1 or 2 |
| 16 | 8 | `st_nlink` | 1 namespace entry |
| 24 | 4 | `st_mode` | `0100600`: owner-readable/writable regular file |
| 28, 32 | 4 each | `st_uid`, `st_gid` | Initial root identity, 0 |
| 36 | 4 | Padding | 0 |
| 40 | 8 | `st_rdev` | 0 |
| 48 | 8 | `st_size` | Current canonical inode size, 0–4096 |
| 56 | 8 | `st_blksize` | 4096 |
| 64 | 8 | `st_blocks` | 8 units of 512 bytes |
| 72–119 | 48 | Three seconds/nanoseconds timestamp pairs | 0 |
| 120–143 | 24 | Three reserved words | 0 |

Each inode already owns a fixed 4096-byte resident data allocation. The
reported block count stays eight even when its logical size is zero; it is
not computed by rounding `st_size`. Access flags on an individual FD do not
change the inode mode. Duplicate descriptors and separately opened
descriptions of the same inode receive identical metadata despite different
positions or flags.

## Verification

The [December 12 default-runtime receipt](../validation/native-disk-init-mprotect-20261212.json)
retains a six-boot process regression with 54 actual `fstat` requests and
4,320 complete stat-result bytes compared. Those counts include successful
and refused requests; they do not mean all 54 calls succeeded. The
[coverage reconciliation](../validation/coverage-fstat-metadata-20261212.json)
corrects syscall 5 from `NOT_IMPLEMENTED` to `IN_PROGRESS` using that existing
evidence. It introduces no kernel change, new execution or wider syscall
qualification. The resident-filesystem limits above still apply.

Run the standalone native campaign with the existing locked views compiler:

~~~sh
python3 -B tests/test_x86_vfs_fstat.py \
  --compiler-dir .toolchain/link-views-compiler \
  --output build/fstat-native
~~~

The campaign compiles the HIA source twice with an empty `PATH`, checks
byte-identical ELF output and absence of undefined symbols, links it, and
compares every loaded native text byte. Its independent byte-level model
covers every resident size from zero through 4096, descriptor and OFD
placements, duplicate aliases, independent open histories, maximum cursors,
high register bits, stale/malformed state, and both ends of the output window.
Complete before/after roots are retained in a compressed call trace.

A separate raw Linux `fstat` observation checks the actual 144-byte ABI
against `os.fstat`, unchanged user neighbors and shared cursors, and the
`EBADF`-before-`EFAULT` ordering. It records the actual host release and does
not claim a pinned-kernel qualification. Its anonymous memfd has zero links;
the resident named files have one. Device, inode, credentials, allocated
blocks, and timestamps are also separate filesystem policy fields rather
than alleged byte-for-byte Linux matches.

A child process surrounds roots with inaccessible guard pages, makes the
request and full canonical state read-only, and verifies early refusals with
inaccessible unused inputs. The standalone observer does not execute a
privilege transition; default-runtime CPL3 validation is a separate campaign.

The ABI layout and FD-before-output-copy order are based on the repository's
pinned Linux source:

- [x86 UAPI stat layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/stat.h).
- [vfs_fstat, newfstat, and cp_new_stat](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/stat.c).
