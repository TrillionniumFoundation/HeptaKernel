# Public ordinary shift test bodies with existing native provider

This is a standalone replay of the complete ordinary numeric case
bodies and vectors from original `lib/tests/shdi3_kunit.c`. It references the
existing PR #440 libgcc shift/compare provider at a fixed remote commit,
source and native object identity. It does not duplicate HIA source or
replace actual compiler-runtime or kernel linkage.

The original five complete Linux files are locked: the public test,
libgcc header and all three shift implementation files. The three exact
generic helper bodies, exact original target-width word_type/DWunion
definitions and the three complete public test bodies/vectors are
extracted byte-for-byte. The userspace wrapper uses preprocessor
symbol aliases, so each test call resolves to the included original
helper rather than an ambient libgcc helper. KUnit assertion macros
record actual and expected values. Kernel/KUnit suite registration
and module infrastructure are not executed.

Original host LP64 and actual ELF32 i386 QEMU user-mode processes each
run O0, O2 and undefined-behavior trap builds. All six profiles execute
the complete 90 public assertions (18 left, 36 arithmetic right,
36 logical right) with zero failures, including all original positive
and negative integer patterns. A deliberate wrong-left numerical result
wrapper produces all 18 expected failed left-shift assertions in each
actual profile. The original word_type reports 32 on ELF32 and 64 on
ELF64; results are identical even though the profile tag differs.

All 90 original expected results also match both independent native
builds of the exact frozen #440 object and the independent integer
model. This is a test-contract replay, not 90 new independently
discovered vectors or a new source lowering. No new HIA functions
have been added to this branch.

The original helper domain is 0..63. Separate sanitizer trap
subprocesses at -1 and 64 for each of the three shifts on each actual
profile (12 cases) all terminate with SIGILL and no stdout. Those are
not normal differential inputs; the existing native count-validity
export alone rejects those two counts, and no native shift is invoked
with an invalid count.

Reproduce by providing the eight exact files named in the source lock
at their original relative paths in a standalone source bundle:
```
python3 -B tests/test_linux_supplied_shdi3_public_test_v1_native.py \
  --source-bundle SOURCE_BUNDLE --compiler PINNED_COMPILER \
  --qemu-i386 PINNED_QEMU --build NEW_BUILD
```

The whole original kernel KUnit runner and physical i386 HIA remain
HOLD. HIA executes on x86-64, and the original C i386 process executes
under QEMU. No actual kernel, device, scheduler, or compiler toolchain
route is changed or observed.
