# Separate small ordinary copied-value provider extension v11

Snapshot #440 1aace237d80c387308eef230b6c03bf6897ad257. This
independent subset is not a replay or union of v9/v10. It includes ten
internal objects: isolated synthetic code-unit and number projections,
copied range numbers, passive display/count/unit arithmetic, copied
cylinder/head fixed-width geometry, and copied disk statistic
number projection. Four externally qualified source objects from
#438/#442 are pinned by exact source/object SHA-256, Git commit and
blob. No real records, parsers, queues, stats, timers, device I/O,
configuration, output or production operations are invoked.

The two cold sets of fourteen ordinary ELF objects are byte-identical
and link in opposite order. 64 unique export identities and 24 actual
PLT32 relocations are checked, with exact import/export rosters.
Every one of the disjoint subset's 18 internal exported entries
is actually invoked on 1000 deterministic copied model examples in
each link: 36,000 native entry calls. Five referenced provider object
removal tests cause real linker failures, with referenced symbols
and all consumers recorded. Eleven prelink refusal controls include
a compiled same-symbol wrong geometry object. The previous individual
original C comparisons remain their own evidence; this smoke subset
does not execute those prior suites.

    python tests/test_linux_blk_provider_extension_v11_native.py --compiler /path/compiler --build /path/build --unaligned /path/linux_unaligned_fixed_v1.hepta --ctype /path/linux_ctype_v1.hepta --div64 /path/linux_math64_div_scalar_v1.hepta --div /path/linux_div_u64_scalar_v1.hepta

Neither v9 nor v10 evidence is modified, and no union linkage or
whole Linux coverage/production claim is made.
