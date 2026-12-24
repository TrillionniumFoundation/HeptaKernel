# Ordinary Linux memmove, memscan and linked bcmp

The pinned generic Linux v7.3.4 `memmove` is represented by
`native_linux_memmove_v1(buffer:mutbuf,destination:u64,source:u64,count:u64)`.
There is one mutable live view, so overlapping subranges are represented
without creating two overlapping borrows. Both offsets and count are
validated against the single captured extent (maximum 65536 bytes) before
any load or store. A count of zero may name any valid offset up to one
past the view. The result is the destination offset, or
0x8000000000000000 on invalid capture. Forward and backward copy follow
the original address ordering; they preserve the complete view outside
the destination, including real overlapping ranges. Separate object
regions outside the one captured buffer and kernel I/O memory are not
admitted by this adapter.

`native_linux_memscan_v1(readbuf,character:u64,count:u64)` returns the
first matching byte offset or count when absent, unlike memchr's absent
sentinel. The character is truncated to its low byte, and malformed
count/capture returns the same invalid scalar before access.

`native_linux_bcmp_v1(readbuf,readbuf,count:u64)` is an actual separate
HIA native caller that imports the already implemented and source-pinned
`native_linux_memcmp_v1`. It is not a new duplicate compare loop. Both
read-only arguments may overlap. The generic C bcmp implementation returns
memcmp's exact byte difference (represented in u64 two's complement);
only zero versus nonzero is part of the architecture-independent bcmp
contract. The ordinary native caller and exact provider are compiled twice,
the caller's single relocation to native_linux_memcmp_v1 and ABI import
are checked, and an ordinary static symbolic link resolves them. The
linked shared object has no dynamic dependency, undefined symbol, or
remaining relocation. Missing-provider linking is required to fail. A
separately compiled wrong memcmp provider is then linked with exactly
unchanged bcmp caller bytes; the observed bcmp result changes, detecting
the wrong provider through the actual linked call chain. The test does
not claim to be the production kernel's linker or dispatch entry.

Replay:

```sh
python3 -B tests/linux_string_move_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-move.json
```

Original pinned Linux C definitions memmove, memscan, memcmp and bcmp are
extracted without changing their bodies. O0/O2 and the original efficient
unaligned-compare configuration are compiled. The independent model uses
pre-operation bytes to form the move result, explicit byte search, and
exact first difference. The harness checks all small buffer offset/count
combinations, exact whole-capture mutation including true forward and
backward overlap, same offset, empty ranges, canaries, cap and overflow
refusals, guard pages, all byte pairs for scan/compare, and overlapping
read-only bcmp views. A separately compiled reversed-direction memmove
is required to fail on a real overlapping buffer.

Kernel call-site adoption, architecture-specific implementations, FORTIFY,
performance and full Linux acceptance remain HOLD.
