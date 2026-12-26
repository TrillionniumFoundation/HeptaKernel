# Disk-init file transfers

This opt-in frame bridge accepts x86-64 sendfile (40) and copy_file_range
(326) between bounded RAM files under the existing single-task contract.
It composes the initial credential queries and fixed uname identity.
The original dispatcher remains selected for all unrelated operations.

The existing frame adapter validates the raw frame and records all incoming
registers. The transfer branch normalizes only the saved syscall number,
passes saved128, the user page and state9024 to HIA, restores the original
64-bit number, then sign extends the u32 result before the standard publish
step. The two disjoint context slices are adjacent at offset 13536.
The stable page at 0x600000 remains the only supported offset-pointer region.

Concatenating the whole credential bridge with the transfer source would
already require 130 functions, exceeding the disjoint compiler limit of 128.
The [builder](../tools/build_disk_init_transfer_queries.py) instead follows
direct calls from the transfer entry, keeping 30 reachable definitions in
original order. The fallback uses the existing vfs_exec_io_syscalls export of
object 001. Only object 026 is replaced. The frozen base object must compile
byte-identically before the new object is built twice. No compiler limit or
existing syscall provider changes.

Run the native host checks with the locked disjoint compiler in a fresh folder.

~~~sh
python3 -I -S -B tests/test_disk_init_transfer_queries.py \
  --compiler "$DISJOINT_COMPILER" --output build/transfers
~~~

The host test invokes native_disk_init_usercopy_frame with every standalone
[sendfile](native-vfs-sendfile.md) and [range-copy](native-vfs-copy-file-range.md)
case, once with normal syscall numbers and once with nonzero high bits.
It compares every byte in the user page, 160-byte frame, 122880-byte system
context and surrounding canaries with the independent expected state.
The prior uname and credential checks run through the same linked object.

All limitations of the underlying providers remain, including fixed capacities,
single-writer ownership, no pipe or socket targets and no faulting copyback.
A positive result updates the in-memory file. No disk writeback is implied.
The default image and whole-Linux acceptance are unchanged.
