# Direct typed HIA copied stack-limit composition

The pinned earlier copied stack-limit calculation corresponds to original
`blk_stack_atomic_writes_limits` plus head, tail, alignment and chunk
arithmetic. Its direct ordinary HIA form replaces two internal numeric
helpers with typed imports from one independently built provider ELF:

```text
import native_linux_blk_boundaries_compatible_scalar_v1(u64,u64) -> (u64) effects(trap)
import native_linux_blk_pow2_factor_scalar_v1(u64) -> (u64) effects()
```

The compatibility helper computes the actual original boundary
divisibility test with u32-range scalar operands; the factor helper
returns the lowest set bit of a u32-range scalar, including zero when
input is zero and one when input is one. Width failures are adapter
-EINVAL u64 values. The caller prevalidates widths and invokes these
helpers only on appropriate original numeric branches. Its fixed
88-byte input/32-byte output and original four-zero unsupported result
match the standalone copied stack candidate.

The qualified ordinary compiler emits the two undefined typed symbols
and two actual `R_X86_64_PLT32` relocations. The independently emitted
provider ELF exports both numeric helpers; forward and reverse link
orders both replay full original C GCC O0/O2, independent Python,
and prior standalone native arithmetic. The verifier rejects missing or
wrong provider symbol at link and mismatched typed import at compile.
Separate same-name same-ABI mutations of each helper are detected by
actual numeric witnesses; unsupported branch bypass remains unchanged.

Replay:

```sh
python tests/test_linux_blk_stack_direct_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/scratch \
 --original /path/to/pinned-source-files
```

Scope is strictly ordinary copied numeric stack sizing. No actual atomic
write, queue mutation, request, device command, or kernel operation.
