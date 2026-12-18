# Qualification data recovered into a new scene

The original workspace became unavailable. This recovery copies the exact 49 saved qualification files into `/tmp/heptakernel-qualification-recovered-8180-01/original49`; it does not recreate or relabel the old execution scene.

The preserved archive `e726741ceb21e5051d7d49e574446618272c3716` was read through its five existing canonical Base64 parts. All 77 original members and the selected 49 files (9,995,714 bytes, mode 0600) were verified. The data-only recovery completed with exit 0. Compiler, GCC, native and guest calls: zero.

`recovery-report.json` records the missing old root and the new copy identities. Subsequent component runs must bind the new root and check current files; earlier failures or unknown outcomes remain unchanged. Historical scripts and compilers are retained as data and were not executed by this recovery.
