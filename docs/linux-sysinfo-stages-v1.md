# Independently observable native sysinfo and post-native compat stages

This adds two pure ordinary HIA functions without replacing the previous
combined 112→64 compat function or any default dispatch. Original source and
compiler pin are those of the verified `linux_compat_sysinfo_v1` candidate.

- `native_linux_sysinfo_scale_v1`: exact 112-byte initial LP64 value image
  with page unit 4096 to a 112-byte native image. Input padding is ignored;
  explicit, alignment and trailing padding are initialized zero, matching the
  original memset before sampling. Unsigned totalram+totalswap addition wrap
  or overflow during the twelve shifts preserves page-unit memory values;
  otherwise original u64 per-field shift and unit one. All supplied numeric
  bits are preserved or transformed according to the original scalar phase,
  with no live acquisition or user-pointer access.
- `native_linux_compat_sysinfo_project_v1`: already-scaled native 112-byte
  value image whose unit is one or 4096 to 64-byte compatibility image. The
  original upper32 check of totalram/totalswap selects the downscale only when
  unit is one. Cast/narrow and zero padding are exactly the previous verified
  compat block. Both possible input unit contracts are explicit.
- All invalid lengths or unit-domain failures return unsigned -22 with no
  output write. Both inputs are explicit byte values, not live kernel state.

The test actually compiles both exported staged functions and the original
combined function, then links their distinct ELF objects into one shared
object. Per cold linked build, 13,344 actual stage chains are compared at the
112-byte intermediate and 64-byte final output with independent original C
fragments (GCC -O0/-O2) and a literal Python integer model. The independently
compiled prior combined HIA output must also match the final 64 bytes.
4,096 direct post-native inputs cover both exact units independent of whether
they would arise from an initial sample; 95 explicit guard cases remain
no-write. Two cold link builds must have identical object and shared-object
bytes.

The previous one-unit native overflow limit mutation, genuinely **masked**
by the final compat result, now fails at the intermediate 112-byte native
observation: original unit one and mutant unit4096 differ; separate compat
projection still yields exactly the same final64 bytes. Bypassing the
native addition-wrap guard also changes the observed 112-byte result.
No live reads, actual syscall execution, copy_to_user, permissions, or
kernel dispatch are qualified.

```sh
python3 tools/author_linux_sysinfo_stages_v1.py --linux-root /path/to/pinned-linux --output /tmp/sysinfo-stages.hepta
cmp src/linux_sysinfo_stages_v1.hepta /tmp/sysinfo-stages.hepta
python3 tests/test_linux_sysinfo_stages_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --build /tmp/sysinfo-stages-qualification
```

Receipt: `compatibility/linux-sysinfo-stages-v1-local-receipt.json`.
