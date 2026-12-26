# Xtensa original Kbuild evaluated but exact FSF core mismatch HOLD

Genuine signed kernel.org GCC14.2.0/binutils2.42 evaluated all three untouched
original Linux ARCH=xtensa Kconfig profiles. Original testconfig 21/21
passed; configuration, auto.conf and dependency bytes agree on independent
cold replay. The resolved core is FSF and big endian.

However actual compiler numeric feature macros contradict the original
pinned FSF core header in 16 of 40 comparable features (e.g. 32 physical
registers vs 64, integer MULL available vs absent). Separate genuine
Bootlin LX60 comparison conflicts with FSF in 18 of 40; comparison across
all eight original physical variant core headers found no matching
candidate in either toolchain. Official kernel.org GCC8.5/minimum-eligible
GNU ld2.36.1 and GCC14.2 both emit MULL for the same actual optimized
integer multiplication probe, while FSF XCHAL_HAVE_MUL32=0. Actual
assemblers accept MULL/S32C1I/SEXT, which the FSF header declares absent.
Those raw outputs, original headers and signed tool provenance are retained.

The original evaluated Kconfig gate returns exit 2
`PARTIAL_EVALUATED_XTENSA_CORE_HOLD`. Actual ELF94 and Kconfig success
cannot establish the required core identity. No qualified profile or
generated kernel runtime claim is made; this archive is intentionally
excluded from the qualified cumulative aggregate.

Recheck: `python3 validation/linux-kconfig-evaluated-xtensa-hold-20261224/replay.py`.
