# Native page-order planning for the bounded physical allocator

`src/alloc_order.hepta` implements the positive-size result of Linux
`get_order(unsigned long)` for the 64-bit, 4 KiB page profile. It also reports
whether the minimum power-of-two run fits the supplied **total** HIA PMM arena
capacity (1–65,536 pages). The original Linux zero-size result is unspecified;
this entry explicitly refuses it rather than treating it as a Linux behavior.

The request is exactly two little-endian u64 words `(size_bytes, arena_pages)`.
The reply is three little-endian u64 words `(status, order, run_pages)`; the
u32 return is the status. Status 1 means fewer than 24 reply bytes and no
write. Status 2 means malformed request with two zero result fields. A valid
request emits the exact order and run size, with status 3 if the run exceeds
the total arena length, otherwise status 0. Reply bytes after byte 23 are
untouched; the third ABI region is unused. Inputs must be valid and disjoint.

For a positive size, the word `(size_bytes - 1) >> 12` lies in [0, 2^52-1],
so the loop executes at most 52 iterations and the final one-bit shift never
requires 64 bits of shift count. Pass `(ALLOC_RUN, run_pages, run_pages, 0)` to
the existing single-owner HIA PMM to apply this plan, aligning the run to its
own size in physical frames. The allocator can still decline due to
reservations, address alignment or fragmentation. No page is allocated by the
planner and no real buddy lists, reclaim, GFP policy, zone selection or SMP
ownership are implemented. No Linux completeness or production gate credit.

## Independent native check

Put the exact upstream Linux `include/asm-generic/getorder.h` from
[the locked source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/asm-generic/getorder.h)
in a local file. This header is verified by the test and not vendored.

```sh
python3 tests/test_alloc_order.py \
  --compiler "$PWD/.toolchain/compiler/native-compiler" \
  --linux-getorder /path/to/getorder.h
```

The independent test compiles the unmodified header with minimal host `fls64`
and compile-time `ilog2` shims, alongside a separate integer ceiling model.
The pinned HIA compiler builds both the planner and the unchanged PMM twice,
under an empty PATH; the loaded executable sections match the emitted native
sections and both native objects have no undefined symbols. Report:
[alloc-order-20261129.json](../validation/alloc-order-20261129.json).
