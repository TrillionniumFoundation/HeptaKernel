# Native bounded iovec cursor advancement

`src/vfs_iovec_advance.hepta` implements the numeric cursor transition of
Linux 7.3.4's IOVEC/KVEC advance arm without copying payload bytes or following
any iovec base address. This provides a reusable native slice for vectored
read/write iteration independently of the scalar dispatch preflights. No VFS
object or open-file position is updated by the planner.

## Wire contract

All fields are 64-bit little-endian unsigned integers. Request fields are
`segment_count, first_segment_offset, remaining_count, requested_advance`,
then exactly `segment_count` length words. The segment count is limited to
1,024. This bounded x86-64/4 KiB-page profile admits only geometry whose total
length is no greater than `MAX_RW_COUNT` (0x7ffff000); the remaining count
cannot exceed total length minus offset. An empty segment list requires zero
offset and count. Otherwise the offset cannot exceed the first segment's length.

Reply fields are `segments_to_drop, new_first_segment_offset,
new_remaining_count, advanced_bytes`. The bytes advanced are clamped to the
input remaining count. With a nonzero count, zero-length segments and exact
segment boundaries advance the cursor even for a zero-length request. With a
zero input count, the cursor is unchanged, matching the helper's early return.
The reply's segment count is relative to the supplied list, not an absolute
pointer.

Return 0 for a valid plan; return 1 without writes when fewer than 32 output
bytes are supplied; return 2 with a cleared 32-byte reply for a malformed
request. Reply suffix, input and third ABI buffer remain unchanged. One bounded
length pass validates the geometry and a second bounded pass locates the new
cursor. This path does not validate userspace pages, perform user copies, run
callbacks, implement other iterator families, or claim a live readv/writev
implementation.

## Reproduce

```sh
mkdir -p build
curl --fail --location \
  https://raw.githubusercontent.com/gregkh/linux/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/iov_iter.c \
  --output build/linux-iov_iter.c
python3 -B tests/test_vfs_iovec_advance.py --compiler /absolute/path/to/native-compiler \
  --linux-source build/linux-iov_iter.c
```

The test pins the complete upstream file by SHA-256 and Git blob, compiles the
unaltered IOVEC/KVEC numeric helper within a minimal userspace adapter, then
compares native output with that helper and an independent prefix-boundary
oracle. The Linux public entry's clamp is reproduced before calling the
extracted helper; the adapter does not simulate a kernel VFS.

The Dot run passed 50,615 calls against both oracles plus malformed and
short-buffer controls. Two real builds using the repository-locked compiler
matched byte-for-byte, imported no symbols, and linked with all 10,776 .text
bytes unchanged. Emitted object SHA-256:
`0ab5101f322ea43f16aa00bae2b3797c02ec7cf498f0e774643859ab28252c0c`.
Full Linux acceptance remains HOLD.
