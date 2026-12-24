# Checked Linux generic next bitmap-bit scan

Five independent HIA borrowed-buffer exports: find next set, zero, AND, AND-NOT, or OR bit. The contract is little-endian Linux LP64 bitmap words capped at 4,096 bits. For oversized sizes return encoded -EINVAL first. Otherwise offset >= size returns size without reading any root; scanning then requires at least ceil(size/64)*8 bytes in every root. Invalid capacity returns encoded -EINVAL. These shape checks are the adapter's contract, not an assertion that raw Linux defines invalid pointer behavior.

The HIA code loads words from 8 byte accesses (including unaligned borrowed roots), masks the first word below offset, scans complete words, clamps any found tail bit to size, and uses a bounded six-step binary search for the first bit of the candidate word. Roots are read-only. The independent oracle compiles the exact locked whole Linux source's original FIND_NEXT_BIT macro, five original function definitions, BITMAP_FIRST_WORD_MASK, and generic __ffs. A C adapter copies valid little-endian bytes into aligned unsigned-long words; invalid shape is refused without calling raw Linux. The Python reference iterates individual bit positions.

With the existing qualified core/disjoint compiler artifacts and a fresh external evidence directory:
```sh
python3 -I -S -B tools/author_linux_find_bit_v1.py --check
python3 -I -S -B tests/linux_find_bit_native.py build --component find_bit \
  --core-compiler "$CORE_COMPILER" --disjoint-compiler-dir "$DISJOINT_COMPILER_DIR" --output "$EVIDENCE/build"
python3 -I -S -B tests/linux_find_bit_native.py run --build-report "$EVIDENCE/build/report.json" --output "$EVIDENCE/host"
python3 -I -S -B tests/linux_find_bit_native.py verify --report "$EVIDENCE/host/report.json" --output "$EVIDENCE/replay"
python3 -I -S -B tests/linux_find_bit_v1_compare_original.py --host-report "$EVIDENCE/host/report.json" --output "$EVIDENCE/original"
python3 -I -S -B tests/linux_find_bit_v1_negative.py --host-report "$EVIDENCE/host/report.json"
```

Actual x86-64 qualification: 12,998 distinct cases at two borrowed pointer alignments (0,1), 25,996 HIA calls and full saved replay; 17,790 original Linux scan calls, 7,768 original Linux no-read calls, 438 checked adapter invalid shapes; zero exact word mismatches. 7,419,964 complete root/guard bytes compared. 15 mutation refusals and 40 actual domain/precedence controls.

The first compile was rejected by the existing exact ABI check: the candidate had incorrectly encoded read as bit 1 rather than bit 2. Only the candidate's ABI field was corrected (read+trap = 10). The original C oracle first hit the host C library's annotation macro redefinition under -Werror; a guard around the shim resolved it without changing Linux source or compiler flags.

The currently measured maximum native host stack requirement is 16,720 bytes. Passing the existing host gate does not mean this fits a 16-KiB kernel stack, much less leaves realistic call-chain headroom. Kernel stack reduction, actual owner integration, concurrency and memory ordering remain open. This does not establish allocator or production correctness, architecture parity, or any syscall migration. Whole Linux acceptance remains HOLD.

## Bounded single-accumulator stack reduction

The next revision replaces 8-way byte-load unrolling with an eight-round loop. At each byte position it combines the operand bytes before placing them into a single 64-bit candidate word; bitwise operations distribute across disjoint byte lanes. The same word mask, first-bit search and tail clamp follow. The previous revision's evidence above remains a historical baseline.

All 12,998 original cases at both alignments, complete root/guard bytes, independent original C and unchanged Python oracle, saved replay, and all 15 mutation/40 boundary controls were freshly re-run. The independent comparison JSONL bytes are identical between revisions. Native maximum stack requirement falls from 16,720 to 12,544 bytes, with every export decreasing; object size also decreases. This is below 16 KiB in the isolated native measurement, **not** evidence of sufficient space for a Linux call chain, interrupt nesting, or owner/allocator integration. See the separate stack-reduction evidence summary.
