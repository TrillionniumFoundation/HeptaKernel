# Direct typed HIA scalar zone-number composition

The preceding source-locked zone geometry implementation covered
`disk_zone_no`, `disk_zone_capacity`, and `bio_straddles_zones`
with copied numeric records. This alternate caller uses a separately
compiled ordinary native HIA provider for `disk_zone_no`:

```text
import native_linux_blk_zone_no_scalar_v1(u64,u64,u64) -> (u64) effects(trap)
```

Provider arguments are sector offset, chunk sectors (u32 range), and
normalized zoned feature (0/1, in the compiled zoned-config profile).
The provider returns the original zone number with u32 narrowing,
zero for inactive feature, or -EINVAL as u64 for invalid domain.
The caller maintains the existing 56-byte input / 24-byte output ABI,
prevalidates provider arguments, calls the provider at the starting
sector, and uses a second actual provider call for the final sector
only when the BIO has nonzero sectors. It preserves original u64
endpoint wrap and zone-capacity selection.

The ordinary compiler creates a real undefined provider symbol and two
`R_X86_64_PLT32` relocations in the caller ELF. Forward and reverse
link orders compare against original C GCC O0/O2, Python, and the prior
standalone native implementation. Missing and wrong provider symbols
are refused by the linker; typed signature/result mismatch is a
compiler refusal. An intentionally wrong same-name same-ABI provider
is exposed by the native differential, while the inactive feature
case remains unaffected.

Replay (same source locks as standalone zone geometry):

```sh
python tests/test_linux_blk_zone_direct_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/scratch \
 --original /path/to/pinned-source-files
```

This is strictly ordinary user-space copied scalar geometry. There are
no real disk zones, zone changes, device commands, request submission,
kernel operations, or production integration.
