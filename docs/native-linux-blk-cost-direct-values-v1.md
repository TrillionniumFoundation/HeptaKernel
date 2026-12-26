# Exact shared div64 provider for copied block cost callers

Two prior ordinary copied numeric candidates qualify pinned Linux
absolute/relative I/O cost scaling and read/write cost coefficient
generation/size calculation. This revision replaces each internal
unsigned division with a true typed HIA import:

```text
import native_linux_div64_u64_scalar_v1(u64,u64) -> (u64) effects(trap)
```

Both callers share the exact separately authored math provider from
[math PR #442](https://github.com/TrillionniumFoundation/HeptaKernel/pull/442),
commit `295ae1c1adec44decc355b1ed949c70a980ae798`, file
`src/linux_math64_div_scalar_v1.hepta`, blob
`cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61`. The test checks
the exact qualified provider source SHA-256 and object SHA-256. No
duplicate provider source is introduced; use that exact external file
for independent replay before branch integration.

The caller ABIs remain identical to the previous copied cost values
and coefficient values candidates. Their original wrap and zero input
branches remain intact. The scaling caller prevalidates nonzero u32
weight; the coefficient caller only divides where the original
numeric prerequisites ensure a nonzero divisor. All-zero coefficient
inputs skip division entirely. The fixed-page-size step may use the
same mathematical division primitive because its original LP64 macro
has the exact nonzero constant divisor.

The ordinary compiler emits one real undefined provider symbol and
`R_X86_64_PLT32` relocation in each caller ELF. Both callers link with
the one independently emitted math object; forward/reverse link orders
compare complete original GCC O0/O2, independent Python, and prior
standalone native HIA values. Missing/wrong provider links and both
typed mismatch compilations are refused. A same-name same-ABI wrong
numerical provider is detected by each caller; zero-input bypass and
zero-weight adapter refusal remain intact.

Replay:

```sh
python tests/test_linux_blk_cost_direct_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --provider /path/to/exact-linux_math64_div_scalar_v1.hepta \
 --build /path/to/scratch --original /path/to/pinned-source-files
```

Scope is only copied arithmetic. No real cgroup, cost policy, weight,
budget, scheduling, accounting, device or I/O is changed.
