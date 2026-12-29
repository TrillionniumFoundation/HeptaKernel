# Direct typed HIA metadata length arithmetic

Pinned original `bio_integrity_bytes` calls
`bio_integrity_intervals` in its enabled compile profile. This ordinary
native candidate implements that numeric call through a real typed HIA
import and separately compiled scalar provider:

```text
import native_linux_blk_metadata_intervals_scalar_v1(u64,u64) -> (u64) effects(trap)
```

The provider accepts a copied u32 sector count and interval exponent
9..40 and returns the original numeric interval count; invalid domain
returns u64 -EINVAL. The caller maintains the earlier copied-value
32-byte/16-byte ABI, prevalidates parameters, preserves original u32
product wrap, and retains the disabled compile-profile comparison stub
without calling the provider. The profile selector is a host test ABI
only, not an actual device/OS configuration control.

The ordinary HIA caller ELF has one real undefined provider symbol and
`R_X86_64_PLT32` relocation. Separately emitted provider and caller
objects link both orders. The test compares original enabled/disabled
C functions compiled at GCC O0/O2, independent Python, and the prior
standalone native HIA implementation. Missing and wrong provider
symbols fail linking; inconsistent typed import fails compilation.
A same-name same-ABI erroneous interval provider is detected by a
numeric witness, and the disabled-profile comparison remains unaffected.

Replay:

```sh
python tests/test_linux_blk_metadata_direct_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/scratch \
 --original /path/to/pinned-source-files
```

This is pure metadata **length arithmetic**, not real integrity checking
or generation, protection state, metadata mutation, device commands,
request submission, or production replacement.
