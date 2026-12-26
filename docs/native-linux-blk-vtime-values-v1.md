# Linux copied virtual-time size/seek cost arithmetic

This ordinary LP64 HIA candidate qualifies the original numeric result
of `calc_vtime_cost_builtin` and `calc_vtime_cost` using fixed copied
scalar inputs. It neither reads nor mutates a real cursor, cgroup,
device, request, queue, scheduler, accounting or I/O policy.

The input contains eleven LE u64 fields (88 bytes): starting sector,
copied cursor, BIO byte size (u32), operation flags (u32), merge flag
(0/1), then read page/sequence/random coefficients and write
page/sequence/random coefficients. Output is one LE u64 cost.
Invalid outer width/shape returns u64 -EINVAL without a write.
Valid buffers must be separate.

Original empty and non-read/write branches return zero before seek.
The page count is floored at one for a nonempty read/write. A nonzero
cursor uses the original modular u64 sector difference cast to signed
64-bit by Linux's `abs` macro, then absolute magnitude in pages.
The exactly signed-min difference is undefined by that original C
macro: the adapter refuses this case without output modification only
if its original branch would evaluate the absolute value. Empty or
non-read/write inputs do not evaluate it. The strict random-seek
threshold and merge base-cost bypass remain unchanged, and u64 cost
product/addition wrap is retained.

Exact selected C bodies, constants, enum definitions and original
`abs` macro are extracted from full source pins. The minimal scalar
C fixture performs no actual I/O or layout access. Two GCC optimization
levels and an independent Python modular-integer model compare with
actual native HIA ELF. Replay:

```sh
python tests/test_linux_blk_vtime_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory contains the four pinned basenames.
No deployment of a real scheduling or cost policy is claimed.
