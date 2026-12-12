# Native pathname metadata in the disk runtime

## Scope and qualification boundary

This increment connects the bounded HIA pathname metadata owner to the
ordinary frame bridge used by the single-process disk runtime. The request
uses the existing fixed 4096-byte VFS user window and two-file resident
namespace. The standalone component's contract and earlier 18,671-call
qualification are recorded in [native-vfs-path-stat.md](native-vfs-path-stat.md).
The runtime integration has its own image and execution evidence.

**The bounded runtime integration passes its host and guest campaigns.**
The [qualification receipt](../validation/native-disk-init-path-stat-20261212.json)
binds the implementation, image and separately counted executions.
Whole-Linux acceptance remains **HOLD**.

## Frame routing and data ownership

The ordinary frame entry retains three roots: raw frame160, user4096 and
context13712. Existing process admission and saved-register capture precede
ordinary syscall dispatch. The low32 syscall selector now routes `stat(4)`
and `lstat(6)` to the pathname metadata owner. `fstat(5)` retains its
descriptor metadata route. The VM frame continues to delegate ordinary
calls to this same frame entry.

| Context interval | Bytes | Role |
| --- | ---: | --- |
| 0..96 | 96 | Two resident namespace rows |
| 96..320 | 224 | Captured request128 followed by namespace96 |
| 320..4512 | 4192 | Existing ordinary I/O arena |
| 4512..13536 | 9024 | Canonical descriptor graph and execution pin |
| 13536..13664 | 128 | Captured register record |
| 13664..13680 | 16 | Result tag and full-width result |
| 13680..13712 | 32 | Single-process state |

The pathname route first borrows read-only saved registers and namespace
plus a disjoint mutable packet. It calls the existing
`native_vfs_open_packet` import and ends those loans. It then borrows the
completed packet and canonical state read-only and invokes the complete
embedded `native_vfs_path_stat` body with the existing mutable user root.
Those loans end before result publication through the established adapter.
An unexpected packet-construction refusal publishes the existing I/O error
result. The new route introduces no import, public entry, view layout or
privileged instruction.

The component's private `pst_*` names remain separate from the retained
`fstat_*` definitions. The original resident bridge, capture adapter and
complete fstat body remain bound by byte-exact source composition checks.
The pathname body is copied in full from the qualified standalone source;
the frame binding records both its original source and embedded-body hashes.
The ordinary native gate must admit the complete regenerated object and
its actual additional packet call.

## Observable results

Every admitted pathname request constructs the packet before lookup,
including requests that return a metadata errno. The captured raw frame
changes only the full-width RAX result. The context retains its namespace,
I/O arena, canonical graph, execution pin and process record; it publishes
the request packet, saved registers and `(1, result)` adapter request.

A successful metadata operation writes exactly the selected 144-byte stat
interval in the fixed user window. A metadata refusal preserves the complete
user window. The frame expectations independently specify capture and context publication
while explicitly reusing the earlier component pathname oracle. They compare
all 160 + 4096 + 13712 bytes, including locations outside the requested output.
Shape and stopped-process refusals preserve all three roots. Capture refusal
retains the existing rule that only the adapter-request area is cleared.

`RDI` supplies the pathname pointer and `RSI` the output pointer at their full
64-bit widths. The 64-byte bounded pathname capture admits an optional
single leading slash and resolves the current two-row namespace. Empty or
missing names return `ENOENT`; unsupported path forms return `EOPNOTSUPP`;
an unterminated 64-byte name returns `ENAMETOOLONG`; a boundary reached before
that scan limit returns `EFAULT`. The metadata owner validates the full
descriptor/inode graph and execution pin before output publication, using
the exact error precedence in its component contract.

Pathname/output overlap is supported after all pathname reads complete.
Successful metadata queries preserve descriptor occupancy, open-file
positions, references, inode generations and file bytes, including a full
descriptor table. The result reflects the selected resident inode's current
size after earlier writes or truncations in the same process.

The output is the existing x86-64 144-byte stat layout: device1, resident
inode1 or2, link count1, regular-file mode0100600, size0..4096, block size4096
and block count8. IDs, device-special fields, timestamps, padding and reserved
fields are zero. Namespace aliases do not increase the fixed link count.
These are bounded resident metadata semantics; the original ext2 inode
metadata and general Linux filesystem metadata remain outside this owner.

## Frozen image and object composition

The image retains 64 native objects. Comparing all unlinked object identities
against the preceding mprotect image changes only zero-based object 26, the
ordinary frame bridge. VM caller63, the boot object and all nine compiler
identities remain equal. The new frame object contains 72,265 text bytes;
two complete compiles produce the same object. The final ordinary graph has
32 objects, 70 ABI records and 47 relocations. The earlier intermediate
frame/stack graphs have 68 records and 42 relocations; their distinct counts
are retained in the qualification receipt.

| Artifact | Bytes or count | SHA-256 |
| --- | ---: | --- |
| ELF32 | 1,935,248 | `9865e5cf7140e930e23e1d1264fa01d9d3ba6704ef54f2310e438837ca22fbdf` |
| ELF64 | 1,939,992 | `39807ca8f7d54598fcef04b0960b753ea39be662253620043b0e563873841375` |
| Frame object | 1 object | `294c22c3d6ddfdded6ce16e1f57e30176419d882f1b02f73f99e502c166c458b` |
| Complete runtime report | 223 source inputs | `f0f1a677c6734642680fa8fafa8e4198f7b98365c09be24c7acfd24f0d90c073` |

The recorded reserved kernel interval is `[0x100000,0x3ae000)`. Both ELF
formats grow 32,768 bytes. The remaining difference to the existing
`0x3ff000` metadata ceiling is 331,776 bytes; this arithmetic does not qualify
future image growth. The new 223-input manifest reconciles with the previous
216 inputs as 212 unchanged, four changed, seven added and zero removed.

## Qualification and reproduction

The receipt distinguishes ordinary native frame calls, actual disk-loaded
user syscalls, pure expectations, saved-record consistency checks and
historical component executions. A saved-record replay adds no new execution.
Every fresh guest case uses the same frozen runtime image on either PC or
Q35, with QMP limited to observation, stopping and termination.

The complete current-image frame campaign has passed 869 actual native
entries and 15,614,192 complete-root comparison bytes. Its added pathname
group contributes 372 bridge calls: 316 metadata requests (274 publications
and 42 metadata errors) plus 56 outer refusals. The other 497 entries repeat
the existing ordinary, identity, fstat, process, shape and capture cases.
The loaded native text remains byte-identical after execution, and all 122
host input identities were reread. This host campaign executes no guest code.

Three fresh current-image regressions also pass: the ordinary disk campaign
uses 12 boots and 308 captures/returns; process/fstat uses six boots and
150 captures/144 returns, including 54 fstat requests; bounded mprotect uses
four boots and 140 captures/returns. These 22 boots and 598 captures/592
returns are newly executed on this image.

The focused pathname campaign passes four first-attempt boots: PC and Q35,
each with an active metadata lifetime and a full-descriptor-table lifetime
ending in exit_group. It records 118 captures and 116 complete returns,
including 30 stat and 24 lstat requests. Those 54 pathname requests comprise
36 successes and 18 expected errors. Eight additional fstat requests contribute
six successes, giving 42 saved 144-byte stat structures and 6,048 compared
metadata bytes. Two terminating exit_group calls do not return. The focused
input set contains 279 frozen source identities.

The four guest programs observe truncation to zero, growth to 513 bytes,
absolute and overlapping paths, low32 syscall selection, full-width pointers,
path/output refusals and metadata queries with all eight descriptors occupied.
Final checks compare the complete frame/VFS/process context, canonical state,
copy window, all six initial user pages and the existing runtime-owner records.
Per-call stat and return records are directly retained by the user program;
intermediate complete kernel-state bytes are model expectations, not direct
observations. The two terminal lifetimes also verify final descriptor cleanup.

Together these are **26 fresh boots, 716 actual syscall captures and 708
returns** on one new image. The eight nonreturning calls are six process
regression exits and two focused exit_group calls. The earlier standalone
18,671-call campaign and the 869 ordinary host entries are counted separately.

The optional guest observer can select metadata syscall numbers 4/5/6. Its
default remains the prior fstat5-only path. A separate preservation check
inverts the exact support/hook edits and compares old/new ordinary and fstat
program source, plans, objects and both ELF forms byte-for-byte. It assembles
six programs and executes none; these assemblies add zero boots.

The Make entry points are:

```sh
make disk-init-runtime
make test-native-vfs-frame-bridge
make test-disk-init-path-stat-runtime
make test-disk-init-runtime test-disk-init-process test-disk-init-mprotect-runtime
```

Use the compiler-location variables documented in [build.md](build.md) when
toolchains are outside the default directories. The focused guest target
accepts `DISK_INIT_RUNTIME_OUTPUT`, `QEMU`, `QEMU_BINARY` and
`DISK_INIT_PATH_STAT_RUNTIME_TEST_OUTPUT`; its default result directory is
`build/disk-init-path-stat-runtime-guest`. Each execution requires a fresh
output directory. The separate `test-native-vfs-path-stat` target reproduces
the earlier standalone component campaign.

## Remaining scope

This integration retains the fixed user-copy window, two resident regular
files, single process and existing architecture transport. General directory
walking, symbolic links, mounts, arbitrary user pointers, faultable usercopy,
newfstatat/statx, original ext2 metadata, concurrent mutation and complete
Linux process and filesystem semantics require further implementation and
qualification. No full-Linux completion gate closes because of this increment.
