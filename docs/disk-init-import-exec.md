# Import the two ext2 files and launch exec through one ordinary HIA caller

The optional `--import-compiler` adds the ext2 import to the start of
the existing exec path. The entry takes the disk image read-only, an
83,120-byte early view and the original 66,792-byte startup view. A
failed import returns its 64-bit status directly. Fetch and ELF
preparation run only after a successful import.

Assembly still describes the initial memory layout. The linked image
contains identical 107-byte requests at the original read-only location
and at runtime offset 608 in the alignment gap. The latter is lent
read-only while the importer borrows the distinct 9,024-byte state
at offset 74,096. These loans end before the HIA entry lends the
512-byte runtime prefix to fetch. Both requests are checked in both
ELF images. QEMU also checks the resident copy, imported generations,
sizes, data prefixes, pin and epoch.

## Build and verify

Use the variables and the compiler set from [resource and snapshot
startup](disk-init-resource-snapshot.md), including SNAP and PAGES.
The compact compiler uses the existing pinned disjoint producer.
The isolated rebuild checks both authored source identities, then
executes the initial build and three self-rebuilds. It preserves the
existing compact compiler lock.

```sh
python3 -I -S -B tools/rebuild_disk_init_compact.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output build/compact
python3 -I -S -B tools/rebuild_disk_init_compact.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output build/compact --verify
COMPACT=build/compact/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_import_exec.py --import-compiler "$COMPACT" \
  --exec-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --snapcall-compiler "$SNAP" --anon-compiler "$ANON" --anon-context --loader-compiler "$KERNEL" \
  --pages-compiler "$PAGES" --timer-roots --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --import-compiler "$COMPACT" \
  --stop-compiler "$BOOTCALL" --output build/import
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/import --output build/import-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/import --output build/import-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/import --output build/import-guests
```

## Evidence and limits

The ordinary prelink gate admits seven exact objects, thirteen ABI
records and seven relocations, including the unchanged importer at
index 025. The builder compares the compact and disjoint machine
frames for the same HIA body. Their ordinary metadata is identical.
Each compact private frame saves 496 bytes and the public wrapper
saves 48 bytes.

The host test compares all bytes and status values with separate
calls for ten successes, thirty import refusals and fifteen exec
refusals. It also checks 192 single-bit length changes.

The integrated build with the original frame has 111 native objects,
149 external native calls and 16 direct assembly calls. The new boot
peak is 20,432 bytes. With the existing threefold allowance and 4 KiB
reserve, the required size is 65,392 bytes out of 65,536. Only 144
bytes remain above that requirement. All four stack proofs must be
rerun for any further call graph change.

Eighteen fresh PC and Q35 boots and offline replay check 364 calls.
The new missing-VFS cases remove the first file from the directory
and verify a phase-4 ENOENT without entering fetch. The 390 negative
checks include wrong import roots and lengths, failed-import traces
with an extra fetch and changes to every observed VFS word. The
default boot configuration and full Linux acceptance are unchanged.

## Construct the import request at run time

Add `--import-request` to the compact build and to
`tests/test_disk_init_import_exec.py` to give HIA ownership of the
request initializer. With this option the assembly image reserves
a zero-filled slot. The caller checks all 107 bytes before writing
anything. A nonzero byte returns EINVAL without starting import.
After checking the three outer extents, HIA fills the two record
lengths, versions, path lengths and the paths `/vfs/alpha.bin` and
`/vfs/beta.bin`. The original read-only assembly request stays
available as an independent reference.

The guest checks each private constructor entry and return. On
admission, allocation or short-disk refusal the slot remains zero.
Once the constructor runs, the contents must match the immutable
request even if import fails. The two call graphs have the same
20,432-byte boot peak and the same external and assembly counts.
The constructor profile passes 349 host cases, including a stale
byte at every offset. The 18 guest boots and replay check 412 calls,
with 422 negative controls.

## Reduce the boot import stack

Pass `--import-block-size` to the same builder and host test. The
option requires `--import-compiler` and works with either request
initializer. Only object 025 in this boot link changes. The ordinary
ext2 source and archived object stay unchanged. Both the disjoint
and compact compilers reproduce the archived bytes in subviews mode
before compiling the same boot variant. Its private `block_size`
reads all four bytes at 1048 using the existing little-endian loop
and computes the same checked shift without a nested `r32` call.

The builder checks that the ordinary ABI records stay identical and
that both objects have zero relocations. It admits the new digest
with the compact caller, verifies the actual importer text in both
kernel images and reruns the four whole-image stack proofs. The
combined boot peak decreases from 20,432 to 20,176 bytes, leaving
912 bytes after the 64,624-byte requirement. The assembly and
external call counts stay the same.

The host test uses a separate link of archived object 025 for the
reference. It compares both private readers against all 64 defined
shift counts with a guarded extent ending at byte 1052. Seven invalid
superblock encodings exercise import refusal with unchanged state.
There are 448 checks with HIA request initialization and 346 with
the immutable request. With both options, PC and Q35 pass 18 fresh
boots and replay of 412 calls. Negative controls include a false
claim that the new kernel contains the archived importer.
