# Explicit Hexagon ISA v60 original-Kconfig profile, separate from v2 HOLD

The original three untouched Hexagon configuration profiles request ISA v2
and remain HOLD in the earlier immutable checkpoint. This opt-in lane
starts each profile from the exact same original raw bytes, then uses the
pinned original Linux `scripts/config --set-val HEXAGON_ARCH_VERSION 60`.
The saved pre-seed and immediately post-seed semantic maps differ in
exactly one field. Original Linux olddefconfig preserves the explicit
value 60; original syncconfig and independent cold olddefconfig/syncconfig
yield byte-identical raw config, auto.conf and dependency outputs.

Actual LLVM 19.1.7 compiler accepts -mv60 (exit 0), reports
`__HEXAGON_ARCH__=60` and emits actual relocatable ELF164, 32-bit LE with
the explicit v60 option. Three explicit profiles qualified and original
upstream testconfig 21/21. This is not untouched original v2 acceptance,
not an automatic setting change, and not a full kernel or HIA execution.
Status is `PARTIAL_EVALUATED_HEXAGON_EXPLICIT_VERSION_PROFILE`; original
qualified profile aggregate remains strictly unchanged and refuses this
additional seeded scope as a distinct profile family.

Recheck: `python3 validation/linux-kconfig-evaluated-hexagon-v60-20261224/replay.py`.
