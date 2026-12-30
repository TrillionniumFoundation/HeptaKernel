# Original Linux C reference for Base64

This directory prepares a source reference for the two versioned Base64 adapters. It performs byte checks, Python syntax checks and a static include-graph check. It does not compile C or HIA, load a target library, invoke either original C function, or repeat the already completed source interpreter campaign.

The original 13 functional source files are copied unchanged from the source stage published at HeptaKernel commit b13626feb84eb7ce8992e9c6292f3072575eca88. That commit also publishes four source qualification records; those four records are not substituted for any C observation. The root's source campaign completed 9,057 interpreted calls. The present C preparation contributes zero interpreted or native calls. This work is an independent fixed-input directory, not a Git clone.

## Interfaces and exact admission

The public entrypoints are:

| Reference symbol | Physical arguments in order | Return |
| --- | --- | --- |
| reference_linux_base64_encode_v1 | source pointer, source length, destination pointer, destination length, padding, variant | Complete u64 |
| reference_linux_base64_decode_v1 | source pointer, source length, destination pointer, destination length, padding, variant | Complete u64 |
| reference_linux_base64_observations_v1 | none | Complete u64 |

All lengths and scalar flags at these interfaces are complete unsigned 64-bit words. The source length must be at most 2,147,483,647. The destination length must be at most 9,223,372,036,854,775,807. Padding must be exactly 0 or 1 and the variant exactly 0, 1 or 2. The variant order comes from the complete original enum: standard, URL-safe, IMAP. No high bits are silently discarded.

Every guard operates only on metadata. Before reading either root or allowing an original write, the wrapper computes a content-independent sufficient capacity using unsigned 64-bit arithmetic:

| Operation | Required destination capacity |
| --- | --- |
| Encode | Let q = n / 3 and r = n % 3. Require 4q plus zero for r = 0, otherwise 4 when padding is enabled or r + 1 when it is disabled. |
| Decode | Let q = n / 4 and r = n % 4. Require 3q plus r - 1 only when padding is disabled and r is 2 or 3. |

Encode also rejects a required output above INT32_MAX because the original function returns int. This permits source lengths through 1,610,612,733 with padding and 1,610,612,735 without padding; the next source length is refused before data access. The largest decode bound remains below INT32_MAX for every admitted source length. All intermediate capacity calculations fit comfortably in u64.

A missing capacity or any other metadata failure returns 18446744073709551360, the versioned encoding of -256. Both complete roots are unchanged and the original function is not entered. There is no arbitrary small-buffer limit. The prospective native campaign must not execute an admitted large view over a shorter allocation.

The capacity rule is intentionally conservative. A padded final quartet that eventually writes one or two bytes still requires capacity for three. Such a short output does not authorize the wrapper to inspect content first or weaken the metadata gate.

Both admitted roots must be physically resident, stable, owned and disjoint. The destination is exclusive. For an admitted zero-length extent, the hosted fixture supplies a pointer into a real owned object, even though no root byte needs to be accessible. This preserves the original same-object pointer subtraction used to return zero. A NULL raw pointer is not an admitted ordinary owned-object fixture. No original C invocation with NULL pointer subtraction is claimed. Metadata-refused raw ABI probes may use inaccessible pointers because all such refusals precede byte access.

## Original outputs are observed directly

After admission, the wrapper narrows the checked source length to int and the checked padding/variant to the original types. It calls the retained original function on the actual source and destination addresses. It directly sign-extends the original int return to u64. It does not parse input, compute expected bytes, roll back writes, initialize a temporary result buffer or copy model output into the destination.

The source is an exact-length byte array. There is no NUL pre-scan, whitespace filtering or additional terminator store. Embedded NUL bytes are ordinary input bytes. Successful encode or decode writes only its returned prefix; the rest of the destination remains directly observable.

The original decode function emits three destination bytes immediately for every complete valid quartet. A later error returns u64(-1), 18446744073709551615, while retaining that prefix. The wrapper preserves those actual writes. For example, a sufficiently provisioned decode of Zm9v==== returns -1 after the original function has written foo. Invalid unused tail bits, such as Zh or Zm9 in unpadded mode, retain their original error behavior.

A return value alone does not determine original entry. Empty input can successfully return zero after entering the original function. A padded short input can fail without reading source bytes after entering the original function. Every metadata-admitted call, including ordinary decode errors, records one original entry.

## Observable original-entry marker

A private volatile u32 marker is reset to zero on every wrapper invocation. It is assigned one immediately before the actual original call. The getter performs a separate volatile load and zero-extends it. Its low 32 bits are therefore the current wrapper's actual admitted-call marker; its upper 32 bits are fixed zero. There is no WARN counter.

The compile contract explicitly includes -fno-inline. The original functions keep their exact names and unchanged bodies, and their declarations and definitions have hidden visibility. The two wrappers and the getter alone have default visibility. The marker does not claim an instruction-level trace inside the original body.

A future harness must serialize each wrapper call and its immediately following getter. Calls to one reference instance are not thread-safe. The wrapper does not substitute a cumulative counter or infer entry from a successful return. This source version includes both the volatile marker and -fno-inline from its first frozen revision.

## Complete original C, tables and type definitions

All Linux originals are fixed to gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

The wrapper includes the entire unchanged lib/base64.c. Both complete functions, all three forward alphabets, every reverse-map initializer macro, the complete signed reverse-map arrays, and the original export markers remain present. The two function regions and complete table/macro region are also independently bound by their byte offsets and hashes from the HIA source lock. They are not rewritten or separately substituted during compilation.

The full original include/linux/base64.h is included through an explicit forwarding shim. Its enum and function declarations remain unchanged. BASE64_CHARS is retained with the header but is not expanded by either selected function or the wrapper. This reference does not claim to qualify unrelated uses or overflow behavior of that macro.

The integer types are supplied by two complete original headers: include/asm-generic/int-ll64.h and include/uapi/asm-generic/int-ll64.h. The first provides the original s8/u8 through s64/u64 aliases; the second provides the original fundamental signed/unsigned declarations. The exact complete bool declaration is extracted byte-for-byte from the retained full include/linux/types.h and included as one small original region. Whole include/linux/types.h is retained as provenance and is not claimed to be compiled.

The original lib/tests/base64_kunit.c remains complete in the copied source snapshot. Its previously extracted literals belong to the independent source catalog. This preparation does not run the original KUnit code, its random generator, or its benchmark.

Six locked environment headers provide the remaining compilation context:

| Shim | Limited role |
| --- | --- |
| linux/types.h | Include the exact original integer headers and bool region; enforce the hosted representation with static assertions. |
| linux/kernel.h | Single-evaluation likely/unlikely branch predictions through __builtin_expect; no branch tracing configuration. |
| linux/export.h | Suppress kernel symbol publication in the hosted reference. |
| linux/string.h | Empty guarded header; the complete selected original C unit calls no string helpers. |
| linux/base64.h | Forward to the complete original public header. |
| asm/bitsperlong.h | Declare the explicitly asserted LP64 environment. |

No system standard header participates in the prospective translation unit.

## GCC implementation profile

The reference is deliberately restricted to GNU GCC in GNU C11 mode, with eight-bit bytes, 32-bit int, LP64 long and pointers, the original fixed-width aliases, and signed plain char. Static assertions check these properties and sign-extending signed right shift. The compile flags also include -fsigned-char and -fwrapv.

The original reverse table contains signed s8 value -1 for invalid input. Integer promotion therefore makes some original expressions left-shift a negative signed int. This is not guaranteed by ISO C, and -fwrapv alone is not a justification. The required behavior is GCC's documented signed-left-shift extension together with its two's-complement, signed bitwise, and signed-right-shift conventions.

The relevant official section is [GCC implementation-defined integer behavior](https://gcc.gnu.org/onlinedocs/gcc/Integers-implementation.html). The complete retrieved HTML and original HTTP GET metadata are retained under tests/fixtures/linux_base64_v1/compiler-profile/. The exact same HTML identity is already bound by the HIA source lock. GCC's documentation also says signed-shift sanitizers can diagnose these cases; no sanitizer claim is made here.

The prospective actual compiler must be identified and satisfy this restricted GCC profile. A macro check alone is not a substitute for recording that actual compiler's identity and invocation. No Clang, alternate compiler, ISO-portable-negative-shift or arbitrary architecture result is claimed. The -fwrapv flag remains explicit configuration, separate from the signed-shift rationale.

The original byte arithmetic and bounds are otherwise narrow: encode assembles at most 24 bits, valid decode groups assemble at most 24 bits, and admitted return lengths fit int. Invalid signed table values continue through the original expressions under the fixed documented GCC profile.

## Exact source checker and later native gates

tools/check_linux_base64_v1_host_reference.py exposes check(root=ROOT) and reference_files(root=ROOT). The latter returns the full checked input identity map and the parsed host-reference lock. It does not import the HIA author, model or source interpreter. It pins the complete lock, all 13 frozen source inputs, six complete originals, the bool slice, six environment headers, wrapper, compiler documentation and support files.

The prospective C translation unit has exactly 12 file dependencies: one wrapper, one whole original C file, three whole original headers, one original bool region and six environment headers. The static repository and staged include graphs each have 13 edges and are compared after mapping every stage path to its exact repository file. This is a lexical check, not an executed preprocessor or an observed compiler depfile.

The future actual compilation must use the locked flags, -nostdinc, the two explicit include directories, one oracle.c translation unit and real -MD/-MF output. It must retain the original depfile bytes and require its resolved file set to equal all 12 locked members. No extra preinclude, system header or alternate implementation may enter through the staging map. The actual shared object must expose exactly the two reference wrappers and one getter, with no undefined dynamic symbols. Those compiler, dependency and ELF gates remain pending.

The public source-only target is:

    make -f tools/linux_base64_v1_host_reference.mk check-native-linux-base64-v1-host-reference PYTHON=/usr/bin/python3.14 BASE64_REFERENCE_REPORT=/absolute/new/report.json

The target only performs the static checker and uses a create-only report. The preparation does not provide a target that compiles or runs the original algorithms. It does not change default runtime adoption, guest qualification, networking qualification or the full-Linux acceptance HOLD.
