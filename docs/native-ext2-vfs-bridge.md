# Native HIA resident VFS bridge over actual ext2 imports

The native coordinator in `src/x86_vfs_resident_bridge.hepta` replaces four
assembly-sequenced VFS calls with one HIA call. Actual disk contents reach the
existing canonical resident VFS through the qualified snapshot and ext2 import
owners. User code then reaches that state through real `SYSCALL` entry and
full CPL3 return. The earlier [syscall composition](native-ext2-vfs-syscall.md)
remains intact as a separately qualified baseline.

This closes a bounded native composition gap. It does not complete the ext2
family, VFS, Linux syscall ABI, boot or whole-kernel acceptance gates.

## Interface and ownership

The exact interface, emitted with `hepta.hia.program.disjoint.v1`, is:

```text
native_vfs_resident_bridge(saved:readbuf, user:mutbuf, context:mutbuf) -> u64
```

All three roots must be resident for the entire synchronous call and physically
disjoint. The mutable user and context roots must be exclusively owned. The
callee checks exact lengths 128, 4096 and 13536 before accessing their payloads.
An ordinary length mismatch returns full-width `-EINVAL` with all root bytes
unchanged. This is a shape check, not a pointer-provenance or mapping check.

| Context region | Offset | Bytes | Ownership |
|---|---:|---:|---|
| Explicit two-file namespace | 0 | 96 | Read-only during the bridge |
| Native request packet | 96 | 224 | Private scratch |
| Native staging arena | 320 | 4192 | User page plus private 96-byte reply |
| Canonical VFS state | 4512 | 9024 | Existing FD/OFD/inode/exec-pin graph |

Initialization remains an explicit earlier operation. In this guest, the
existing ext2 importer receives `context+4512` and length 9024 while the whole
state is zero. Its two files are private copies of actual ext2 regular files,
each at most 4096 bytes. Namespace aliases are supplied separately. The disk
snapshot and active virtio DMA ownership remain retained.

The bridge performs these native calls in order:

1. Construct the request from `saved128` and namespace96.
2. Copy the entire resident user4096 page into the private arena.
3. Dispatch using disjoint packet224, arena4192 and state9024 sibling views.
4. Copy the arena's user prefix back to the resident user root.

Every loan ends before its parent view is reused. Constant sibling ranges use
the existing disjoint profile; the ordinary subviews profile cannot admit this
overlapping-lifetime sibling graph. No profile or compiler contract was relaxed.
The dispatch result stays `u64` across the last call, preserving both large
seek results and negative Linux errno encodings.

An unexpected packet or staging helper failure returns `-EIO`. No transactional
rollback is promised after dispatch has published descriptor or inode state.
Syscall errors may still change private packet and arena scratch. Namespace
validation and syscall-number signed-low32 normalization retain the existing
native provider contracts. The raw-frame adapter runs outside this bridge,
once before and once after the native VFS call.

## Native code and the actual boot graph

The bridge's unchanged source compiles twice with an empty PATH to identical
objects. Its native text is 2523 bytes. The ordinary graph contains 27 objects,
62 ABI records and 40 rel32 calls and passes the existing 32-object prelink
gate. Six standalone capture, entry, frame and device objects bring the actual
boot graph to 33 objects. This does not claim a general mixed-profile prelink
gate for all 33 objects.

The builder verifies every sealed object, complete native text, declared
relocation, allocated section and ELF64/ELF32 load image. Guest qualification
binds seven actual assembly CALL sites. Those sites include one bridge entry;
the four internal calls are bound by the native object and relocations rather
than separately observed runtime counters.

Initial assembly still supplies boot transitions, frame-adapter calls, the
bridge view arguments and fixed observation/stimulus code. HIA performs the
device snapshot, ext2 import, syscall capture/return, packet and staging
composition, syscall routing and VFS state decisions.

## Formal host and guest qualification

The [evidence capsule](../validation/native-ext2-vfs-bridge-20261211/README.md)
retains both campaigns, their original raw outputs and an independent review.

| Campaign | Observed result |
|---|---|
| Fresh 1/4 KiB ext2 host inputs | 100 bridge calls, 4 native imports, 6 ordinary length refusals; all pass |
| Returned host file bytes | 14,544 bytes compared independently |
| PC and Q35, 1/4 KiB positive guests | Four boots, each with 22 actual syscalls and full returns |
| PC and Q35, missing second file | Two atomic `ENOENT` refusals before entering user mode |
| Total actual syscall / bridge / CPL3 return pairs | 88 / 88 / 88 |
| Complete bridge context comparisons | 2,625,984 bytes |
| Canonical-state subregion comparisons | 1,750,656 bytes, included within context accounting |
| Complete user and neighbor comparisons | 1,130,496 bytes |
| Native sector reads | 49,152 across six actual device snapshots |
| Whole snapshots and backing disks | 25,165,824 bytes each |

The host compares complete saved, user and context values and checks loaded
native text before and after calls. Fixtures are created after native code is
frozen. Host guard/address assertions are retained as execution checks; the
host trace does not retain raw guard/address bytes for independent replay.
The guest evidence retains its complete memory dumps, including external-root
guards and the immediate 32-byte suffix after user4096, and all six paging
pages per boot. Neither intermediate staging state nor internal four-step
runtime call counts are claimed.

The guest syscall sequence exercises Linux numbers 0, 2, 3, 8, 17 and 32,
including shared-offset `dup`, cursor-preserving `pread64`, short/EOF/empty
reads, descriptor close/reuse, a full-width 4,294,967,309 seek, `EBADF` and
unsupported number 39 returning `ENOSYS`. Higher number bits are also checked
against the unchanged signed-low32 router. These are bounded behavioral
observations, not completion of the corresponding Linux syscall obligations.

## Reproduction and remaining boundaries

The two normal Make targets use the same seven qualified compiler profiles:

```sh
make test-native-ext2-vfs-bridge-host
make test-native-ext2-vfs-bridge
```

Set the compiler directory variables and `QEMU`/`QEMU_BINARY` as for
`test-native-ext2-vfs-syscall`. Each output directory must be fresh. The existing
native ext2 syscall CI builds those toolchains once and runs both baseline and
bridge campaigns. Local qualification is independent of remote CI completion.
`--smoke` and native-build reuse are development-only and cannot qualify the
formal six-boot campaign; optimized Python execution is refused explicitly.

Every call eagerly copies the full 4096-byte user page, including zero-count,
EOF and unsupported-number calls. No faultable or no-touch-on-zero usercopy is
qualified. The caller is one BSP with stable mappings, no scheduling, no nested
syscalls, IF/DF clear, CR0.WP set and SMAP/FSGSBASE/LA57 disabled. Physical user
backing, low boot/native/BSS, active DMA, context and snapshot intervals remain
disjoint and are checked using the actual linked image and page tables.

Mounted ext2, per-read device I/O, dynamically owned process address spaces,
filesystem writes and recovery, persistence, asynchronous block completions,
SMP, scheduling, file exec composition and default-kernel integration remain
separate obligations. The whole-project closure result remains **HOLD**.
