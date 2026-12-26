# Exact original fixed scalar same_type_test body

Original stock Linux lib/tests/overflow_kunit.c exact blob
19cb03b25dc57a6fcb452c2ec491560c491c8e7a at original commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Selected entire unchanged
same_type_test function contains only fixed signed/unsigned 8/16/
32/64-bit scalar type sets, extrema type checks and local int
unevaluated-expression side-effect checks. No pointer expressions
or actual address, allocation, range, kernel state or device test.

Original C host O0/O2/UBSan and actual preferred-v23 native link
forward/reverse run the exact original body with a local expectation
fixture. Public original C compiler.h/compiler_types.h/overflow.h
macro identities checked. The original extrema constant expressions
and C typeof classification remain C. HIA only evaluates explicit
integer-width/sign identity descriptor pairs in the already qualified
castable_type_projection mode0, bits=0 (no input value); no C compiler
inference or general identity between distinct C aliases of equal
width/sign is claimed. Original side-effect checks still run against
the actual local expressions, which the C inquiry leaves unevaluated.

Stock count variable is never incremented and the info callback
correctly reports zero; independent original fixed type-set expansion
counts and actual assertions, not that counter, establish coverage.
LP64 8x8 pairs x17 assertions plus seven local non-evaluation
assertions =1095 assertions, 1091 actual type trace inquiries.
All five positive host profiles byte-identical 19638-byte typed trace,
SHA256 babe3075cee58c8035795b46194625d5429a1ff926362a432ca8f2c0171a636c.
Actual native host 2182 quantitative typed projection calls total,
zero failures. True original i386 O0/O2 bodies each must execute
6x6 pairs x17 +7 =619 assertions and615 trace inquiries, internal
count and zero-failure gate, original ELF32 under QEMU. Seven positive
profiles total6713 original assertions. Wrong expected first matching
u8 type pair causes nine stock assertions to fail in C and native
host, and true i386 wrong expected exit1.

Reproduce using original public source/headers, exact preferred-v23
cold pack and previous exact QEMU/libgcc32 identities:
```
python validation/native-linux-upstream-same-type-body-ordinary-20261224/run.py \
 --upstream /path/to/overflow_kunit.c \
 --compiler-header /path/to/original/compiler.h \
 --compiler-types-header /path/to/original/compiler_types.h \
 --pack /path/to/v23-cold-pack --qemu /path/to/qemu-i386 \
 --libgcc32 /path/to/exact-libgcc.a
```
No duplicate HIA export or compiler modification; no actual kernel
test execution or production replacement.
