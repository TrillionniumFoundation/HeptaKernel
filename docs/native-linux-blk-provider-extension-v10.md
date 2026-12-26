# Small ordinary copied-value provider extension v10

Separate incremental subset at #440 snapshot
a7b423f5f44a824794064a755782c610549001a4. The earlier v9 receipt
and remote reproducibility proof remain untouched; this is not a union
replay or new whole-kernel coverage claim. The six copied callers
(CRC synthetic bytes, latency average arithmetic, block-size geometry,
byte allowance arithmetic, zone geometry, synthetic BE word sum) and
two internal providers share six exact externally qualified source
objects from #434, #438, #439 and #442.

Fourteen ordinary relocatable objects, 52 unique exports, and 15 actual
PLT32 relocations were locked by source/object SHA-256, external Git blob
and commit, exact import/export roster and relocation counts. Two cold
object sets were byte-identical, link in opposite order without
external dynamic dependencies, and compare 1000 model rows per caller
in each link: 12,000 actual calls. Seventeen prelink refusal controls
include a compiled same-symbol mutation; removal of every referenced
provider object yields eight real failed links, with all actual user
objects and witness symbols separately listed. The initially generated
unsupported HZ input is retained as two genuine no-write refusal
checks: only 100/250/300/1000 are in the accepted fixture domain.

Use the exact provider inputs listed in the lock:

    python tests/test_linux_blk_provider_extension_v10_native.py --compiler /path/compiler --build /path/build --div64 /path/linux_math64_div_scalar_v1.hepta --load /path/linux_sched_calc_load_scalar_lp64_v1.hepta --log /path/linux_log2_values_scalar_v1.hepta --bit /path/linux_bit_scan_v1.hepta --wide /path/linux_wide_mul_div_scalar_v1.hepta --unaligned /path/linux_unaligned_fixed_v1.hepta

The previous per-candidate original-C comparisons remain authoritative for
their own domains. The extension uses only copied-value models and
synthetic byte examples; no real timers, samples, zones, queues, metadata,
disk I/O, or production integration.
