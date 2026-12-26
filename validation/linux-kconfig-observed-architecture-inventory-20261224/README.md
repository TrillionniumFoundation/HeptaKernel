# Original Kconfig structural observation: all 21 physical architectures

This independent observation-only inventory joins the eight immutable
63 target-qualified original Kconfig profile scopes and two original
target-HOLD scopes. Both held architectures actually ran all three original
Kbuild profiles, original upstream 21/21 testconfig and independent cold
raw config/dependency equality. The original Hexagon ISA v2/LLVM fallback
and Xtensa FSF/genuine compiler core mismatches are explicitly retained
as target HOLDs, never added to the qualified target aggregate.

- Qualified original target profiles: 63, 21 ARCH requests, 19 physical dirs.
- Actual original Kconfig structure observed: 69 profiles, 23 ARCH requests,
  21 physical dirs, 117,354 parsed include memberships, 1,901 union files,
  1,684 common files, 42 original lexical candidate paths not observed in
  these bounded original executions.
- One nonlexical original include remains ARM Kconfig-nommu.

The separate explicit Hexagon v60 opt-in scope does not alter the original
default or original observation denominator. Unobserved paths are not
proved unreachable; Kconfig evaluation is not a Linux/HIA kernel build,
boot or complete behavior qualification. All completeness flags remain false.

Replay: `python3 validation/linux-kconfig-observed-architecture-inventory-20261224/replay.py`.
