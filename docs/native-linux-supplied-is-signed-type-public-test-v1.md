# Original numeric static type tests and independent HIA type semantics

This is a deliberately limited ordinary type qualification of the
pinned public `lib/tests/is_signed_type_kunit.c`. The exact whole original
test and compiler header are locked. The original
`is_signed_type(type)` macro is extracted exactly. Preserve all twelve
original numeric/non-pointer assertion lines and both enum definitions.
The two pointer type assertions are omitted and not evaluated. There is
no actual pointer operation or kernel execution.

For real host LP64 ELF64 and real QEMU i386 ELF32 target C compilers,
compile actual static assertions against that exact macro, and execute
the original numeric assertion body with ordinary counting assertions.
The Linux plain-char profile is explicitly selected with
`-funsigned-char`. O0, O2 and UB trap builds all yield the same twelve
original classifications, zero failures. The explicit `-fsigned-char`
negative profile fails the original plain-char assertion in each
actual architecture, and additionally causes the actual corresponding
static assertion to reject compilation. The `long` C width is genuinely
32 vs 64, not a preprocessor simulation.

Separately, HIA has explicit signed and unsigned numeric types. It
does not implement C enum inference, C's plain-char implementation
choice, or C's type-classification macro in this test. Compile a
disposable test-only ordinary type-comparison graph for i8/u8,
i32/u32, and i64/u64. These are test probes, not a new candidate source
provider or C macro replacement. Compare every raw 8-bit ordered pair
for both signednesses and directed raw 32/64-bit boundaries using
independent mathematical signed/unsigned comparisons: 131,328 total
rows on each cold native image. The mixed i8/u8 comparison graph
genuinely refuses compilation rather than silently inferring a shared
signedness. All object/image identities match across two clean builds.

To reproduce, materialize the two whole original files in the lock:
```
python3 -B tests/test_linux_supplied_is_signed_type_public_test_v1_native.py \
  --source-bundle SOURCE_BUNDLE --compiler PINNED_COMPILER \
  --qemu-i386 PINNED_QEMU --build NEW_BUILD
```

No claim is made for the omitted pointer cases, full KUnit suite or
C enum inference in HIA, native i386 HIA backend or any actual
kernel-level type macro replacement. These remain HOLD.
