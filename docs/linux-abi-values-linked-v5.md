# Unified original ABI values provider replay v5 (65 exports)

This independently extends historical 40-, 46-, 56- and 60-export
qualifications, all of whose original source locks, receipts and tests remain
unchanged. Fixed source head `161502a4780566a9cf89fe37e96cbcdd6e9b33e2`.
Two new native objects add two native i386/IA32 stat64 exports and three
legacy-stat outputs. Fourteen exact independently qualified HIA objects
are physically linked into one ordinary ELF provider, with exactly 65 unique
exports, no undefined object symbols or shared dependency entries. Two
separate native compile/link directories produce matching object and provider
bytes.

Fixed inputs: 77 exact repository files, 59 original Linux files, all four
historical provider locks, and exact HIA, QEMU and libgcc32 identities.
The original predicate-only two-argument rusage ABI remains distinctly bound.
All fourteen complete unchanged original suites actually run through the
shared provider (only their positive loader substituted); original C,
generator evidence, original actual ELF32 C witnesses under QEMU i386 user
mode, independent models, guards, and compiled mutants are retained.
Every original transcript hash and receipt field is exact except the expected
change in the two previous pair-only ELF provider identities.

Previous 12 case group sum 315,286; additional stat64 3,574 and legacy stat
7,014 = 325,874 summed original case groups per provider, with 1,294 no-write
shape/profile guards. These are original test group denominators, not
unique cases across different scopes or implemented syscalls. The new stat64
scope preserves original native32 zero pads versus IA32 unwritten pad bytes
with genuinely different seeded output records. The new legacy stat scope
retains original signed native32 size checks versus LP64 oldstat no-size-check,
old device truncation, width-specific UID16 C profiles and original refusal
codes. Both original success/refusal outputs replay unchanged.

Seven actual wrong source/tool/provider conditions remain independently
rejected (including missing linked object and same-65-export compiled wrong
provider with distinct x32 number boundary behavior). Two full independent
cold directories produce byte-identical aggregate receipts.
No real filesystem, identity, clock/task, user pointer, warning/log,
permission, actual usercopy or API syscall/default dispatch is used.
Original 32-bit C witnesses are genuine ELF32 code running in pinned QEMU user
mode, not physical IA32 hardware qualification.

```sh
python3 tests/test_linux_abi_values_linked_v5_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/abi-linked-v5-qualification
```

Actual receipt: `compatibility/linux-abi-values-linked-v5-local-receipt.json`.
