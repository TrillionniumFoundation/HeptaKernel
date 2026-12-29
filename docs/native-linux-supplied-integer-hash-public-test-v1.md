# Exact public integer-only test replay, existing ordinary provider

The provider is already implemented in PR #434. This is a new external
differential/replay qualification only, not a duplicate HIA rewrite.
It pins the existing provider source/object, exact original evidence
and source lock at a verified commit; no HIA source is copied into this
branch. The original whole public `include/linux/hash.h` and
`lib/tests/test_hash.c` are separately pinned at the original Linux
revision.

The exact ordinary integer functions/macros are extracted before the
pointer helper. The exact original `test_int_hash` body, surrounding
generic test definitions and final aggregate OR assertions are included
verbatim in a local userspace C wrapper. The KUnit comparison macros
become counting checks. Instead of the original string-derived input,
use 577 explicit deterministic ordinary integer values, including
powers, inverses of odd multiplication constants and seeded mathematical
vectors. This is neither the original KUnit runner nor its actual
string- or pointer-based input generation. No actual hash table, pointer
hashing, device, security decision, or live kernel state is involved.

Each original C profile (actual LP64 host ELF64 and actual QEMU i386
ELF32) is independently compiled O0/O2 and UB-instrumented trap mode.
The profile word size is defined by the actual compiler target rather
than simulated on a host LP64 executable. Every positive run executes
36,993 copied original scalar predicate and aggregate OR assertions
with zero failures, with identical output within each profile. A true
original aggregate-mask negative control with the sole all-zero input
produces 65 assertion failures in each actual profile.

The two independent cold native builds match the exact previously
qualified provider object, and their linked images agree. All 55,969
ordinary raw32/hash32/two-profile hash64 value comparisons agree with
both original C results and an independent exact-width multiplication
model. There are 16,940 actual differences between the LP64 and i386
generic hash64 results on the same supplied words. These are intended
different original arithmetic profiles, not mismatches. The public
integer subcase uses only widths 1..32; prior #434's LP64 widths 33..64
are not requalified here. Adapter out-of-domain controls retain the
previous refusal value.

To replay, materialize the five exact files named by the lock in a
fresh `SOURCE_BUNDLE` directory, preserving paths:

```
python3 -B tests/test_linux_supplied_integer_hash_public_test_v1_native.py \
  --source-bundle SOURCE_BUNDLE --compiler PINNED_COMPILER \
  --qemu-i386 PINNED_QEMU --build NEW_BUILD_DIRECTORY
```

This does close the previous host-simulated-original 32-math evidence gap.
It does not certify a physical i386 HIA backend (HIA runs natively on
x86-64), actual upstream full KUnit/string/architecture-specific tests,
or any kernel route. Those remain HOLD.
