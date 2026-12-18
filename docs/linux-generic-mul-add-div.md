# Linux generic multiply-add-divide HIA component

`src/linux_generic_mul_u64_add_u64_div_u64.hepta.in` exports `native_linux_generic_mul_u64_add_u64_div_u64(a,b,c,d)`: four u64 values to u64. For d >= 1 it computes the exact mathematical product-plus-addend, divides by d, and saturates a quotient above U64_MAX. No memory or external imports are involved.

This is the generic C numeric contract from Linux commit7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The x86-64 assembly override has a different overflow exception boundary and is not covered by the saturation equivalence claim. Divisor0 is excluded from this contract and all finite cases.

## Current evidence

- Frozen HIA source: `40d056270374ff1eadb3d8c08ffea7101d7bfa60`, 4,303 bytes. The HIA, fixture `92974da88dc3ba705fca7c8ca18f7878a1134cce`, and complete original C reference `56eb137e73e527d1a86746834560b1cbbdab1f71` stayed unchanged.
- Two original compiler calls returned identical 4,264-byte objects, `f172589e385758291db45cad4b8495462eb3bdb9`, with empty stderr. Canonical layout and the complete 352-byte HIALVW01 record were checked. The complete compile scene is preserved by custody READY `e275dc4e134d5858714e9ee7133f2a3711b37d42`.
- One GCC build and one native invocation both exited zero. All 47,950 HIA returns matched the original Linux generic C and independent unsigned-128 oracle. The complete 4,688,242-byte CASE-plus-summary stdout matched the frozen expected bytes `bfc54725bac6e22f0da737815fad5b96eee76b1c` before its final JSON summary was parsed.
- Original native report: `653598297c97b759f5600a438c987072d8703b5c`; original terminal receipt: `7d4df6eef93aef7d3ba743c7dd1f3798db0543df`. The native executable is 21,112 bytes, `593c5424ac3aba5f48b27790556ffab85d6a3217`. Both command cleanups and final cleanup closed without signals or reap actions.
- Saved executable review `e353896b083747c943fb4d9466f942154e5fe330` compared all 3,137 HIA text bytes and all 352 metadata bytes with the original object. There are no object relocations; the final executable stack is non-executable.
- All 14 native task files plus the complete original execution receipt are preserved in the 15-member gzip `73c20221defe27ec9d7a715a1bb9496b8fc98d5c`, with canonical Base64 `5e26d2e3c1aaf9fd01b963af572ea81879b490f2` and manifest `e7eb0aa009726d4fc06b9dcc300ab6b2ab6019ed`. Postchecks covered all 123 retained input/output files, including the original 49 qualification files and six host executables. Prior compile inputs were referenced, not duplicated into the new archive.
- These are finite native results for the generic mathematical contract. The separate source proof addresses the full admitted domain. Full Linux acceptance, dynamic SDK closure, kernel stack and guest execution remain unclaimed.

The implementation uses32-bit limbs and preserves the65th remainder bit during at most64 long-division rounds. The whole-domain argument is in `docs/linux-generic-mul-add-div-proof.md`; the ABI and source relation record exact widths and generic/x86 scope.

## Existing int_pow remains intact

The repository already contains `src/linux_int_pow.hepta.in` (a8eeb1594398c38d56df8b5bdb9f70d628c7002a). Its actual reports record two identical compilations and2531 native HIA values against2531 original C results, with three negative controls. No int_pow source or actual result is changed or re-executed. Earlier source-only language in its historical ABI does not negate later actual results.

The observed component was built under the separately reviewed finite requests. This evidence update changes no HIA or fixture, ordinary build dispatch, compiler limits, kernel or guest path. Original source-only checkpoints and their evidence remain preserved.
