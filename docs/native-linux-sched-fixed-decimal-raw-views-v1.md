# Three complete ordinary supplied raw numeric to decimal native paths

The previous native fixed decimal renderers accepted already-projected fields. This new HIA module binds each earlier field adapter directly to its exact native renderer using one separate disjoint supplied scratch view and a checked immutable reborrow, removing host-side field calculations and formatting. The module is exclusively supplied numeric value processing; no actual proc file, PSI, task, clock, or state is read or changed.

Each export accepts (input:readbuf, scratch:mutbuf, output:mutbuf) as disjoint ordinary views. Exact lengths (in bytes) and output formats:
- `native_linux_sched_loadavg_raw_decimal_v1`: 24/48/72, three supplied fixed-point values to three numeric pairs, excluding process suffix and trailing separator.
- `native_linux_sched_uptime_raw_decimal_v1`: 24/32/48, supplied uptime seconds/nanoseconds and idle nanosecond value to the two numeric pairs and newline.
- `native_linux_sched_psi_raw_decimal_v1`: 32/56/128, three supplied averages and total to the numeric-only label suffix, excluding actual full/some selection.

All shape preflights occur before output or scratch writes. The earlier typed field adapter validates its own original copied numeric domain and writes all scratch fields on success; an uptime fractional value outside the normalized nanosecond range refuses without writes. The caller then borrows the complete immutable scratch range and invokes its existing native renderer, closes the loan, and returns the actual count. Unused output bytes remain unchanged and no NUL is required. Six direct typed PLT32 imports genuinely link three field and three renderer providers; their existing native arithmetic/decimal dependency graph is preserved.

3,152 actual original C numeric-field and independent constrained libc formatting references plus dual cold native complete scratch/byte comparisons (2,048 loadavg, 587 uptime, 517 PSI). Every original numeric source/format literal and ten existing object identities are checked. This is not a full original kernel seq_printf execution. Twenty shape or original numeric domain refusals leave both supplied mutable views unchanged; six genuine missing-provider links fail; a compiled same-typed wrong-field provider is detected by its mismatched scratch contract before output. Existing provider and prior receipt sources remain unchanged. Zero original kernel replacements, live state or deployment.

Replay `tests/test_linux_sched_fixed_decimal_raw_views_v1_native.py --compiler <pin> --build <empty-dir> --decimal-root <exact-#438-checkout> --loadavg-original <pin> --proc-original <pin> --psi-original <pin> --time-original <pin> --math-original <pin>`.
