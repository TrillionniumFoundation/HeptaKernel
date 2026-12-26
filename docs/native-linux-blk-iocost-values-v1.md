# Linux copied I/O cost scalar scaling

This ordinary LP64 native HIA candidate qualifies the pure numerical
`abs_cost_to_cost` and `cost_to_abs_cost` functions from pinned
`block/blk-iocost.c`. It also returns a copied numeric composition
of the two. It does not set cgroup weights, adjust I/O budgets,
schedule any request, modify accounting, or access a live device.

The 24-byte input contains three LE u64 fields: absolute cost, cost, and
copied weight (nonzero u32 domain). The three LE u64 outputs are
scaled cost, scaled absolute cost, and the numerical composition
cost_to_abs_cost(abs_cost_to_cost(input), weight). The original
`WEIGHT_ONE=65536` and `DIV64_U64_ROUND_UP` arithmetic are retained
including unsigned u64 multiplication and rounding-add wrap **before**
division. Consequently the composition need not be an identity;
the test does not assert inverse exactness. Zero or oversized weight
and invalid buffer shape return u64 -EINVAL without writing any output.
Valid buffers must be separate.

Two pinned source files supply byte-exact functions, constant and
LP64 division/rounding macro. GCC O0/O2 original scalar arithmetic and
an independent Python modular-integer model compare with actual HIA
machine code. The HIA checked division lowers to ordinary unsigned
x86-64 `div` and its emitted instruction is observed by disassembly.
The divisor is prevalidated nonzero before the call. Replay:

```sh
python tests/test_linux_blk_iocost_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The input directory contains both full pinned basenames. This is a
copied numeric candidate only, not deployment of an I/O policy.
