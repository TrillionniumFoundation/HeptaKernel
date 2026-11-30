# Native capped PMM fallback in an isolated guest

The opt-in fixture includes a bounded non-HIA observer after the original
Multiboot-v1 bridge, native E820 check and native reservation check have
admitted RAM. It leaves the tracked boot bridge and default targets unchanged.
The original HIA allocator object performs every INIT, CLAIM_RUN,
ALLOC_LARGEST_LE and FREE_RUN call. With page 0 reserved and page 4 claimed in
an eight-frame subarena, neither naturally aligned four-frame run can be
chosen. The observer insists on the first aligned two-frame result at
0x402000 and verifies that the real bitmap and count changed *before* writing
distinct sentinels to both returned identity-mapped physical frames. Then it
reads back both words, restores them, and checks that release restores all
65 of the allocator's bytes.

The negative image changes only the HIA commit call to its read-only mode:
this produces the same outward successful address and size but must stop on
the unchanged bitmap before touching the frames. Positive and negative
images each contain byte-exact native HIA .text independently checked by the
Python runner. The hosted gate requires both positive and negative outcomes
on PC/32 MiB and Q35/64 MiB using actual QEMU, with strict E820/reservation
stage ordering. A generic boot failure cannot pass this control.

```sh
make -f tests/pmm_fallback_guest.mk HEPTA_COMPILER=/path/to/native-compiler
```

This is a qualified fixture for the locked native allocator, not firmware
portability, a general PMM authority, SMP, page scrubbing, or Linux acceptance.
