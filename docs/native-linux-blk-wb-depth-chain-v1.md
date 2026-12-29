# Copied depth and limit arithmetic chain

This is an ordinary two-function arithmetic projection of pinned Linux
`rq_depth_calc_max_depth` followed by `calc_wb_limits` on local copied
scalar fields. It is not the complete `wbt_update_limits` function;
there is no actual WBT state, scale transition, queue depth/rate change,
device, lock, wake, timer or I/O.

The typed ordinary provider exports
`native_linux_blk_depth_scalar_v1(u32,u32,u32)->u64 effects(trap)`.
Its lower32 bits contain the original numeric depth result and bit32
contains the Boolean return. A copied shift-domain refusal returns
U64_MAX, which is distinct from all valid packed results. The arithmetic
blocks are projected from the already verified standalone depth adapter;
its historical source/receipt remain unchanged. Exact provider source
and object hashes are checked, and the caller has one real PLT32
relocation, with opposite link order and no runtime library requirement.

The copied chain ABI takes 32 little-endian bytes: zero-extended u32
queue/default depths and signed step bits, plus u64 copied latency value.
Output 32 bytes: zero-extended depth, original return Boolean, and
zero-extended normal/background numeric limits. Wrong shape/width or
undefined source shift domain returns separate adapter -22 status
without writing. The original depth1 bypass and capped shift/unsigned
wrap behavior are preserved. With copied latency zero, both original
limit results are zero; otherwise depth<=2 yields normal=depth,
background=1. Larger values use u32 (depth+1)/2 and (depth+3)/4
after original addition wrap, not widened arithmetic.

The unchanged original source functions execute consecutively only on
a local scalar projection with host compile-only macro bindings. The
verifier compares original C O0/O2/UBSan, independent arithmetic, two
cold typed-provider objects, opposite caller link order and direct
provider invocation. Original undefined shifts are never executed;
both linked callers and direct provider refuse them. Wrong same-symbol
provider, missing provider, wrong typed signature, five compiled
caller semantic mutants and shape/domain no-write controls are retained.

    python tests/test_linux_blk_wb_depth_chain_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This establishes only the copied arithmetic pair, not full WBT,
scheduler, real device or whole-Linux integration.
