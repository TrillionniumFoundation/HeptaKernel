# Native PMM largest naturally aligned free run

The experimental single-owner PMM accepts opcode 10, `LARGEST_ALIGNED_RUN`,
with all three argument words set to zero. On success the value is the number
of pages in the largest currently free power-of-two run aligned to its own
size in **physical** frames. An empty result is success with value zero. The
query neither claims pages nor supplies an address. A caller holding exclusive
ownership can use `QUERY_FIRST_FREE_RUN(k, k, 0)` to find the lowest address.
Releasing ownership between the calls invalidates the observation.

The existing 32-byte request and 16-byte reply do not change. A bad argument
returns INVALID_ARGUMENT (6) before the state is read. With valid arguments,
BAD_STATE (4) is returned on malformed/uninitialized metadata. The inherited
outer request and reply checks precede decode. State remains byte-identical
on success and refusal. Opcodes 0–9 retain their previous behavior.

After the inherited metadata validation, the native HIA scans the active
bitmap once, starting after the reserved prefix. At each free page it tracks
the free suffix, current maximum, and the next possible power-of-two size
`w`. A size-`w` naturally aligned run ending at the current exclusive
physical frame exists iff the free suffix is at least `w` pages and that
exclusive frame is a multiple of `w`. Checking only the next possible size
is sufficient: if a newly finished run were at least `2w`, its first aligned
`w`-page half would already have been seen. Occupied pages reset the suffix,
not the maximum. With at most 65,536 pages and a physical end at most 2^52,
frame addition, suffix growth and candidate doubling stay in range. This
is O(pages) time and O(1) auxiliary state, not a buddy allocator or a claim
about fragmentation outside the single supplied arena.

## Validation

Run natively using the exact locked compiler:

```sh
python3 tests/test_pmm_largest_run.py --compiler /path/to/native-compiler \
  --report validation/pmm-largest-aligned-run-20261130.json
```

Two local repeated circuits produced identical JSON. The independently
enumerated set oracle covers all occupancy patterns in 1–9 pages at five
physical bases, 32 allocate/claim/free traces, the 65,536-page ceiling,
misalignment and end-of-physical-range cases. The previous HIA aligned
first-fit operation checks the maximum and next size, and native guards
and full-state comparisons verify the read-only contract. Two separately
compiled mutations (start-relative alignment, off-by-one suffix check)
are detected. The prior 10,331-call component suite passed unmodified.

This is a freestanding HIA object called from the native host ABI; it does not
add a guest caller, ownership mechanism, full Linux allocator, or compatibility
gate closure. Both mains and the pinned acceptance ledger remain unchanged.
