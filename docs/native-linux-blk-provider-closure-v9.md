# Native copied-value provider closure v9

Extends v8 with two newly qualified copied latency statistic callers:
the passive predicate/sample/amount calculation and the local union
initialization/summation. The existing canonical div64_u64 and div_u64
objects remain exact shared providers, now each with four consumers.
There are 25 ordinary ELF objects, 34 exports and 21 actual direct
relocations. No real latency control, stat collection, timer, scheduler,
queue, device or kernel state is accessed.

    python tests/test_linux_blk_provider_closure_v9_native.py --compiler /path/to/compiler --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/build

The verifier preserves exact source/object/import/export/relocation
identity, missing/wrong object, same-export wrong arithmetic,
partial-provider, changed caller and six actual missing-provider link
refusals. Both full-roster link orders invoke all 16 ordinary copied
buffer callers on 5,000 inputs each, comparing independent scoped
models. The original C qualification of each component remains separate.
This is a small ordinary copied-value closure, not a whole Linux build,
kernel integration or production readiness.
