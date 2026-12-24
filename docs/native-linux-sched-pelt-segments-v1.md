# Native Linux scheduler PELT segment accumulation V1

Exact `__accumulate_pelt_segments` from locked Linux 7.3.4 pelt.c uses the previously pinned `decay_load`, `mul_u64_u32_shr` and PELT coefficient header. The exact original segment body is separately hashed, and the optional upstream replay re-extracts it from the full Git blob. The independent Python arithmetic evaluates the entire unsigned result modulo 2^32. Inputs with period zero, both segment lengths 0 or maximal u32, and period beyond the original decay cutoff are included even though some would not arise from the ordinary caller. No assumptions about the caller are needed for this isolated pure function.

`native_linux_sched_pelt_segments_v1` accepts exactly 24 LE bytes: u64 periods, u32 d1 zero-extended to u64, u32 d3 zero-extended to u64. Output is one u32 result zero-extended to u64, exactly 8 bytes. Nonzero high bits of d1/d3 and incorrect shape return -EINVAL, with no output write (new wrapper rules). For accepted shape and width the Linux original u32 modulo result is retained, including underflow at zero periods. HIA reuses the previously accepted coefficient and buffer helper bodies verbatim within a separately compiled source, making no changes to that previous candidate or receipts.

Replay:
```sh
python3 tests/test_linux_sched_pelt_segments_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-pelt-segments-replay
```
Optional full upstream replay as in the PELT decay document. GCC O0/O2 and native HIA are compared to the arbitrary precision model, including all elapsed n=0..2019 plus wide n and varied u32 edge values. Verify exact cold objects, untouched inputs/canaries on all calls, 120 width and 105 shape refusals, and compiled mutants for unit, modulo, and both decay terms. No live scheduling, runqueue or PELT state transitions, hardware, production adoption or kernel-level closure are claimed.
