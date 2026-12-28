# Native execution of bounded Linux bitmap_onto

This entry qualifies the existing HIA exports
`native_linux_bitmap_onto32_v1` and `native_linux_bitmap_onto64_v1`
through the retained ordinary native toolchain. The HIA program, ABI,
independent live-word reference, source corpus, literal goldens and all 78
original source inputs remain byte-for-byte fixed.

## One mutable arena and live overlap

The ABI is one mutable byte arena followed by four complete unsigned64
carriers: destination offset, original offset, relative offset and raw bit
count. This uses six physical register words. The count uses its low 32 bits;
the three offsets retain all 64 bits. Internal overlaps share the same
allocation throughout the call.

Admission first bounds the captured arena at 16,384 bytes, then applies the
exact destination/original identity shortcut, then the zero-count shortcut.
Positive counts are bounded by 32,768 and every prefix is checked against the
full padded word extent. A refusal preserves the entire arena and returns
the complete unsigned64 representation of -22.

For an admitted call the destination word extent is cleared before scanning
the relative bitmap. Relative words and original ordinal bits are read from
the current arena after each earlier write. The original literal goldens
include discriminators for snapshotting the relative bitmap, snapshotting
the original bitmap, substituting current rank for visit ordinal, and
32/64-bit padded destination extents. They are retained as actual native
campaign cases.

## Native campaign and observations

The adapter retains every original field and raw carrier from all 3,984
source cases, including intentional duplicate labels. Unique ordinal IDs
preserve their order. It then appends all 128 original literal observations.
All 4,112 cases run at eight byte-alignment classes, giving 32,896 planned
native calls across both exports. Counts become execution evidence only
after the HOST report records a completed campaign.

The private runner is derived from the qualified bitmap-bitremap private
runner using five declared registration/source-selection edits and one
byte-checked decoder-format compatibility edit.
Its compiler, object validation, stack analysis, native loader, raw return,
complete-root observer, guard checks and saved-result reader remain
unchanged. A complete inverse reconstructs the original 57,159-byte parent.
The adapter also retains the complete parent pin validator.

The additional decoder edit handles only the actual two-byte REP STOSB
encoding f3 aa when objdump prints `stos BYTE PTR [rdi],al`. It normalizes
that spelling to the existing implicit-ES spelling, with an exact-byte
assertion. Other encodings and operands retain the existing checks. The
stack-effect model and required stack-capacity policy remain unchanged.

Each saved observation includes all five arguments, the raw unsigned64
return, the entire before/after allocation, both guards and the physical
alignment. The observer compares every byte, including padded destination
bytes and all bytes outside it. One arena preserves exact and partial
overlap; the test harness does not split regions into separate allocations.

Two independently invoked subject compilations must produce the same
ordinary object. The existing prelink and stack checks run before loading.
The HOST path loads the qualified text once. The SAVED path revalidates all
saved records with its process/native-load execution guard active and
records zero new compiler, decoder, library-load or subject calls.

## Inputs and invocation

The original 78-file manifest is copied unchanged to
`tests/fixtures/linux_bitmap_onto_native_v1/frozen-source78.json`.
It retains the historical source-only state. The new derivation record,
complete parent texts, new data controls and native entry are separate
inputs. Their actual identities are recorded in the native build snapshot.

Run the individual CLI stages with isolated Python and a fresh output tree:

```sh
python3 -I -S -B tools/author_linux_bitmap_onto_native_v1.py --output /absolute/output/derivation
python3 -I -S -B tests/test_linux_bitmap_onto_native_cases_v1.py --output /absolute/output/adapter
python3 -I -S -B tests/linux_bitmap_onto_native_v1.py build \
  --component bitmap_onto --core-compiler /absolute/qualified/core \
  --disjoint-compiler-dir /absolute/qualified/disjoint --output /absolute/output/build
python3 -I -S -B tests/linux_bitmap_onto_native_v1.py run \
  --build-report /absolute/output/build/report.json --output /absolute/output/host
python3 -I -S -B tests/linux_bitmap_onto_native_v1.py verify \
  --report /absolute/output/host/report.json --output /absolute/output/saved
```

`tools/linux_bitmap_onto_native_v1.mk` exposes the same stages through
component-specific targets. Its output and compiler variables are explicit.
The new targets are independent of the production-kernel default build.

## Scope of the result

The original source-performance gate remains BLOCKED: the original
worst-case source VM trace exceeds its 65,536-instruction / 8,192-block
budget. The separate expanded source-correctness profile and compiled
native correctness campaign do not change that original resource gate.

This component makes no guest, syscall-completeness or default-runtime
integration claim. Successful native execution closes the original HIA
program's host machine-code execution gap for this bounded ABI. Full Linux
acceptance remains HOLD. Actual executed counts and complete archived
inputs/outputs are published separately from this frozen execution contract.
