# Actual stock overflow numeric type-fit and castability bodies

Same original public stock overflow_kunit.c blob
19cb03b25dc57a6fcb452c2ec491560c491c8e7a from original Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The two selected exact
original C bodies overflows_type_test and castable_to_type_test are
compiled and executed unchanged. The intervening same_type/type-set
tests and all actual pointer, range, size, allocation, device or
state tests remain excluded.

Original overflow.h, compiler.h and compiler_types.h exact blobs
and macro extraction locked. The local C tracing wrapper preserves
the original constant-expression choice and variable non-evaluation
in castable_to_type; original type_min/type_max constant expressions
remain original C. Numeric actual original reference and typed HIA
projection compare result for each expression. Direct original
internal constexpr tests deliberately evaluate supplied numeric test
variables; no claim that HIA infers C compile-time expressions or
captures lexical C identifiers. The earlier original macro identifier
capture evidence remains distinct.

Host LP64 exact original count: 658 overflow expressions (332 runtime/
326 direct constexpr) and 103 castability expressions (20 variable
identity/83 constant), total761. Three actual original C host
O0/O2/UBSan and both preferred-v23 native forward/reverse link orders,
all actual 761 original assertions pass; exact 21650 bytes of
operation/mode/typed input/value/result traces byte-identical across
all five profiles, SHA256
50758c0bd65b8abb20ed9b9b5318f112c5420b64bc891cb882c9ff2bde6c19bb.
1522 actual HIA calls. Original 32-bit preprocessor-selected bodies
independently count453 assertions. Two genuine i386 original ELF32 C
O0/O2 under QEMU each must satisfy actual453 trace/body/assertion count
and zero failures; no native HIA i386 claim. Total 4711 actual original
assertions across seven positive profiles. Wrong first expected result
causes four failing original assertions in original host and HIA host,
and true i386 bad control exits1.

Reproduce using the exact stock source/headers and preferred-v23 cold
pack with fixed QEMU/i386 libgcc identities:
```
python validation/native-linux-upstream-overflow-type-body-ordinary-20261224/run.py \
 --upstream /path/to/original/overflow_kunit.c \
 --compiler-header /path/to/original/compiler.h \
 --compiler-types-header /path/to/original/compiler_types.h \
 --pack /path/to/v23-cold-pack --qemu /path/to/qemu-i386 \
 --libgcc32 /path/to/exact-libgcc.a
```
The first local shim redundantly defined __same_type, producing a
compiler warning; removed the duplicate and repeated the actual entire
fixture with exact original definition only. No actual kernel or
production macro/ABI replacement.
