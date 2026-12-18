# Linux generic multiply-add-divide HIA component

`src/linux_generic_mul_u64_add_u64_div_u64.hepta.in` exports `native_linux_generic_mul_u64_add_u64_div_u64(a,b,c,d)`: four u64 values to u64. For d >= 1 it computes the exact mathematical product-plus-addend, divides by d, and saturates a quotient above U64_MAX. No memory or external imports are involved.

This is the generic C numeric contract from Linux commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The x86-64 assembly override has a different overflow exception boundary and is not covered by the saturation equivalence claim. Divisor0 is excluded from this contract and all finite cases.

## Current evidence

- Source: 40d056270374ff1eadb3d8c08ffea7101d7bfa60, 4303 bytes.
- Complete C reference header: 56eb137e73e527d1a86746834560b1cbbdab1f71.
- Fixture: 92974da88dc3ba705fca7c8ca18f7878a1134cce; 47950 planned HIA returns, equally many original Linux generic calls and unsigned-128 oracle calls.
- Authored JavaScript arithmetic-data checks passed. Complete frozen expected stdout: bfc54725bac6e22f0da737815fad5b96eee76b1c. No candidate HIA/C execution occurred.
- Expected metadata:352 bytes, 9df426418b970040d3244c9728de418290c71827, one HIALVW01 export [1,1,1,1]->1, effects8, contract1, no imports/call sites.
- Actual compiler/object/native/kernel/guest results: null.

The implementation uses32-bit limbs and preserves the65th remainder bit during at most64 long-division rounds. The whole-domain argument is in `docs/linux-generic-mul-add-div-proof.md`; the ABI and source relation record exact widths and generic/x86 scope.

## Existing int_pow remains intact

The repository already contains `src/linux_int_pow.hepta.in` (a8eeb1594398c38d56df8b5bdb9f70d628c7002a). Its actual reports record two identical compilations and2531 native HIA values against2531 original C results, with three negative controls. No int_pow source or actual result is changed or re-executed. Earlier source-only language in its historical ABI does not negate later actual results.

This source package changes no ordinary build dispatch, compiler limits, kernel, stopped memory/guest route, or refs. Compiler and native execution require a separate reviewed request.
