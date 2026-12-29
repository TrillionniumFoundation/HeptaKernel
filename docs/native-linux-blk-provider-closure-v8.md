# Native copied-value provider closure v8

Extends v7 with a newly qualified typed copied depth provider and the
ordinary copied depth/limit arithmetic pair. There are 23 ELF objects,
32 defined exports and 19 direct relocations; the three external
canonical math files and all internal sources/objects retain exact pins.
The new typed provider is internal to this ordinary scalar closure, not
a kernel ABI or live device/queue entry. All prior objects remain fixed.

    python tests/test_linux_blk_provider_closure_v8_native.py --compiler /path/to/compiler --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/build

The verifier checks exact source, object, import, export and relocation
identity, with missing/wrong object, same-export wrong arithmetic,
partial-provider, modified caller and six actual missing-provider
link refusals. Both full-roster link orders invoke 14 copied-buffer
callers on 5,000 inputs each, comparing independent scoped models.
No actual WBT, queue, timer, rate, scheduler, device or kernel state
is accessed. Original C differential qualification remains separate
for each copied numeric component. This is not whole-kernel composition
or production readiness.
