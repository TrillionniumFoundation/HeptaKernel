# Linux scalar bit rotates, candidate qualification

Eight HIA functions implement the Linux generic rol/ror of 8-, 16-, 32-, and 64-bit unsigned words. The word carrier is truncated to the selected width; the shift carries Linux's unsigned-int conversion, which affects only the low log2(width) bits. HIA bounds both shifts by the width mask before performing checked shifts, including shift zero and every multiple of the width. The output is masked to its declared width.

The independently compiled C oracle extracts the eight complete unmodified function definitions from the checked whole Linux header at the exact locked commit. It adds fixed-width typedefs and a carrier adapter, not changes to the original function body. The Python oracle uses direct bit-position permutation, unlike the HIA pair-of-shifts method.

With previously independently qualified original compilers and a fresh external evidence directory:
```sh
python3 -I -S -B tools/author_linux_rotate_v1.py --check
python3 -I -S -B tests/linux_rotate_native.py build --component rotate \
  --core-compiler "$CORE_COMPILER" --disjoint-compiler-dir "$DISJOINT_COMPILER_DIR" --output "$EVIDENCE/build"
python3 -I -S -B tests/linux_rotate_native.py run --build-report "$EVIDENCE/build/report.json" --output "$EVIDENCE/host"
python3 -I -S -B tests/linux_rotate_native.py verify --report "$EVIDENCE/host/report.json" --output "$EVIDENCE/replay"
python3 -I -S -B tests/linux_rotate_v1_compare_original.py --host-report "$EVIDENCE/host/report.json" --output "$EVIDENCE/original"
python3 -I -S -B tests/linux_rotate_v1_negative.py --host-report "$EVIDENCE/host/report.json"
```

Actual x86-64 host qualification: both native subject compiles, static gate, 22,548 original Linux C/HIA/Python words (zero mismatch), all observed words rechecked in saved replay, 17 mutation/contract refusals. Corpus includes all bit positions crossed with every in-width shift, edge words crossed with zero/large shifts, and deterministic random carrier values. No full-domain exhaustive claim. This does not integrate into a kernel, qualify an architecture-specific implementation, or establish a syscall/production milestone; whole Linux acceptance remains HOLD.
