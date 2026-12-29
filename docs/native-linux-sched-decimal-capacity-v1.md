# Ordinary decimal buffer-capacity argument and edge replay

For a supplied unsigned u64 whole part, its decimal representation has at most 20 digits because 2^64-1 = 18446744073709551615. With a fraction constrained to 0..99 and exactly two digits of fractional output, the pair width is at most 23 (20 + decimal point + 2). This bound assumes the pinned numeric provider obeys its ordinary digit rendering contract. The pair adapter checks view cap <=65,536, offset<=size, and size-offset>=23 before writing. Once those checks hold, offsets through the pair end are <=size; no unsigned addition can overflow. Its individual digit calls use decimal capacity 20 and occur only where the verified space is sufficient for their actual output lengths.

For the fixed supplied renderers, the same bound gives:
- Loadavg: maximum 3×23+2 = 71 in 72 bytes. The last pair starts no later than 48, leaving at least 24.
- Uptime: maximum 2×23+1+1 = 48 in 48 bytes (including the final newline). The second pair starts no later than 24, leaving at least 24; the exact terminal fill is allowed.
- PSI numeric-only suffix: maximum 6+23+7+23+8+23+7+20+1 = 118 in 128 bytes. The third pair starts no later than 67, leaving at least 61; the last numeric field and newline fit.

All three validate their input/output sizes and all fractions up front. This is a bounded arithmetic argument for the supplied adapters, not a formal backend or machine-code proof; the separately qualified object pins and actual native tests are necessary evidence.

In this new independent edge replay, 61 values around base-10 width transitions and maximal u64, five fractional boundaries, four buffer/offset profiles including the exact 65,536-byte cap and last allowed 23-byte offset, and simultaneous maximal widths are exercised. The original V1 and shared V2 loadavg renderers agree, the uptime exact 48-byte fill and PSI exact 118-byte maximum are observed. 2,763 comparison cases and 11 no-write refusals pass in two cold linked native builds; all guards and untouched suffixes agree with independent Python formatting. These are additional ordinary reference checks rather than new original C cases; original C numeric/format evidence remains separately indexed in previous receipts. No real clock, memory, proc, or system state is used.

Replay: `tests/test_linux_sched_decimal_capacity_v1_native.py --compiler <pinned> --build <empty-dir> --decimal-root <exact-#438-checkout>`.
