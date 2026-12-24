# Linux generic scalar bit-scan HIA candidate

The five scalar exports implement the generic Linux `fls`, `fls64`, `ffs`, `__fls`, and `__ffs` semantics over a u64 carrier. The 32-bit entry points ignore high carrier bits. The last two names explicitly carry a **nonzero** contract: zero returns the u64 encoding of -EINVAL, not a claim about Linux's undefined zero behavior.

The original generic headers are pinned by full Git blob, SHA-256 and size to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The C oracle compiles those headers on LP64 unchanged; the adapter supplies only Linux integer typedefs/annotation macros and the explicit checked zero behavior. The independent Python oracle uses bit_length and low-bit arithmetic, not HIA's branch-halving algorithm.

## Reproduce the candidate

With the originally qualified core and disjoint compiler artifacts and an external fresh evidence directory, run:

```sh
python3 -I -S -B tools/author_linux_bit_scan_v1.py --check
python3 -I -S -B tests/linux_bit_scan_native.py build --component bit_scan \
  --core-compiler "$CORE_COMPILER" --disjoint-compiler-dir "$DISJOINT_COMPILER_DIR" \
  --output "$EVIDENCE/build"
python3 -I -S -B tests/linux_bit_scan_native.py run \
  --build-report "$EVIDENCE/build/report.json" --output "$EVIDENCE/host"
python3 -I -S -B tests/linux_bit_scan_native.py verify \
  --report "$EVIDENCE/host/report.json" --output "$EVIDENCE/replay"
python3 -I -S -B tests/linux_bit_scan_v1_compare_original.py \
  --host-report "$EVIDENCE/host/report.json" --output "$EVIDENCE/original"
python3 -I -S -B tests/linux_bit_scan_v1_negative.py --host-report "$EVIDENCE/host/report.json"
```

The append-only candidate wrapper only registers this scalar component with the existing strict native build/admission/host/replay harness. The original qualification and stack/load gates remain unchanged.

## Observed qualification

On x86-64 Linux the locked qualified compiler executables were restored from their existing capsule, not freshly bootstrapped. Both subject compiles completed; the HIA object was statically admitted and linked without changing its text. The host made 10,295 calls (2,059 per export), all matched the Python reference. Saved replay checked all 10,295 with zero new execution. Separately compiled original Linux C matched all 10,295 actual HIA words, with 13 independent mutation/contract refusal controls. The first build stopped before compilation because the sparse source checkout was missing pinned prelink locks; restoring those exact files allowed the next build without changing any acceptance gate.

See the compact redacted evidence summary. This is an isolated primitive candidate, not admission into a stock Linux kernel or qualification of a syscall, architecture-specific assembly, boot, SMP, or default runtime. Whole Linux acceptance remains HOLD.
