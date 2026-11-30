# Native PMM: choose and claim one capped naturally aligned run

`ALLOC_LARGEST_LE` (opcode 11) claims the largest available power-of-two
page count not exceeding the caller's cap, using physical natural alignment
and lowest-address first fit at that size. The operand words are
`(max_pages, 0, 0)`, with max_pages a power of two in [1, 65,536].
The request remains 32 bytes. On success a reply of at least 24 bytes
holds three little-endian u64 words: status 0, physical start, page count.
The caller must retain that count for FREE_RUN. Physical start 0 is valid.

A shorter 16–23-byte reply is refused with SHORT_REPLY and the ordinary
16-byte failure prefix. Below 16 bytes the existing ABI returns SHORT_REPLY
and writes nothing. Other refusals retain the existing 16-byte status/zero
format, including INVALID_ARGUMENT (6), BAD_STATE (4), and NO_MEMORY (5).
The third word is not written on any refusal. Prior opcodes are unchanged.

The HIA routine validates state, measures the largest free natural block
using the existing query's bitmap scan, caps that result, then passes the
exact chosen size and alignment to the existing checked contiguous allocator.
Serial exclusive ownership is required from entry to return. There is no
externally visible query/claim gap. A larger free block contains naturally
aligned smaller dyadic blocks, so the minimum of the measured size and the
cap is achievable. Failure cases preserve the complete state. No additional
persistent metadata, allocator generation or ownership service is added.

Run on the locked native compiler after acquiring `src/kernel.hepta` at
exact parent `532ebadaa1ef6ea93dd4e6acb7d386bed3957ff2`:

```sh
python3 tests/test_pmm_allocate_largest.py --compiler /path/to/native-compiler \
  --parent-source /path/to/parent-kernel.hepta \
  --report validation/pmm-allocate-largest-20261130.json
```

The independent set model chooses the size and first fit. The test compares
each native candidate result and complete state with the exact-parent native
allocate-run command and exhausts 1–8-page occupancy at several physical
bases. It also covers randomized shared lifetimes, protocol refusal, actual
physical address zero, a maximum arena and compiled negative controls.
This is not guest wiring or a Linux allocator/SMP acceptance result.
