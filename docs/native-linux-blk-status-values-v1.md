# Linux copied block status and errno values

This ordinary LP64 HIA candidate qualifies the exact numeric outputs of
`blk_status_to_errno`, `errno_to_blk_status`, and `blk_path_error`
from pinned Linux. It is a copied-value lookup and predicate only. It
does not set any actual request error, perform a retry/failover, change
error precedence, issue an I/O command, or touch any driver/device.

The 16-byte input is two LE u64 fields: status code (must fit u8) and raw
errno int32 bit pattern (must fit u32). Output is three LE u64 values
(24 bytes): original errno sign-extended, original status from the
errno input, and original boolean path-error classification (0/1).
Invalid outer width or shape returns u64 -EINVAL and leaves the
output untouched. Valid buffers must be separated.

The original status table has 20 slots but slot 18 is uninitialized:
the original C static table yields errno 0 for status 18, while reverse
lookup of errno 0 returns the first slot, status 0. The candidate
retains this surprising original behavior rather than changing it.
Out-of-table status maps to -EIO; unrecognized errno bits map to
BLK_STS_IOERR, as original. The path predicate is compared as a number,
not used to execute retry behavior. Warning side effects are not tested.

Exact upstream status constants, required numeric errno constants, and
the designated table/function source bodies are extracted and compiled
at GCC O0/O2 from four pinned complete Linux files. Independent Python
reference and actual native HIA ELF compare across all 256 possible
u8 statuses, a dense signed errno interval, and random u32 bits.
Replay:

```sh
python tests/test_linux_blk_status_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory contains the four locked basenames. This is
ordinary numeric qualification only; no production replacement.
