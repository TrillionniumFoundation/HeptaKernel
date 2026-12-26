# Generating the x86 disk-init trap entries in HIA

Add `--trap-stubs` to a `--boot-records` build with the pinned
`--bootstrap-compiler`. Without this option the existing assembler macro
still supplies the entries.

```sh
python3 -I -S -B tests/test_disk_init_trap_stubs.py \
  --bootstrap-compiler "$DISJOINT"
```

## Host construction and verification

The HIA function emits the entries in reverse order. It computes the
distance to the common capture point, chooses the short or near jump
and selects a positive immediate for each vector. The bitmap 0x60227d00
identifies the ten vectors for which the existing ABI expects an error
code from hardware. All others push a zero error before the vector.
IRQ0 still uses its separate native gate at vector 32.

A 514-byte directory records all entry offsets and the end. Its labels
resolve the existing HIA-generated trap table. Only the 2,623 bytes of
executable entries are included from this host output. The generator
is absent from the guest. The existing fault stack checker independently
verifies each push, branch width, target and label. Both ELF32 and ELF64
load segments match the previous integrated build byte for byte.

The host probe accepted both guarded destinations, rejected 128 extent
changes and detected one mutation at every one of 3,137 byte positions.

## Guest scope

The CPU trace covers the whole generated address range through the first
instruction at `fatal_trap`. On PC and Q35 the user UD2 case reached vector
6 with 40 bytes of hardware stack and the capture entry with 56 bytes.
The two trap transitions are counted separately from native calls.
The test gives no execution credit to the other 255 vectors.

The combined faultcall and trap profile runs QEMU at 16 ns per instruction.
Earlier trial rates caused repeated PC translation block records at the
page allocator. The verifier continues to reject repeated records.
The 120-object profile passed 20 fresh boots, 1,322 replayed calls,
two trap entries and 11,304 rejection checks. The 103-object profile
passed eight boots, 24 calls, two trap entries and 6,239 rejection checks.
The previous integrated image passed replay and 8,408 rejection checks.
Fault recovery, nested faults and full Linux acceptance remain open.
