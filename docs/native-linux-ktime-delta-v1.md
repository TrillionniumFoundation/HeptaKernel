# Supplied-value Linux ktime delta, version 1

This independent ordinary scalar leaf implements the selected x86-64 Linux
semantics of ktime_us_delta(later, earlier) and ktime_ms_delta(later, earlier).
Both inputs and the returned signed quotient are transported as complete raw
u64 words. It does not read a clock, accept a pointer, mutate state, import a
provider, or join a syscall/default-runtime path.

The source and controls are a new candidate. Pure model/interpreter execution
must be reported separately from compilation and native execution. No C or HIA
compiler, decoder, gate, native library, guest or privileged execution is part
of this source-stage request.

## Fixed Linux subtraction contract

The upstream source is torvalds/linux at
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Complete source files, including their
copyright and license notices, are retained under
tests/linux_reference/ktime_delta_locked/. The lock is
compatibility/native-linux-ktime-delta-v1-linux-source-lock.json.

| Evidence | Meaning in this selected target |
| --- | --- |
| include/linux/ktime.h | ktime_sub is subtraction; each delta helper converts the result of that subtraction |
| Makefile | KBUILD_CFLAGS adds -fno-strict-overflow before the optional KCFLAGS addition |
| Documentation/atomic_t.txt | Linux documents that this flag implies -fwrapv and two's-complement signed overflow |
| Documentation/core-api/wrappers/atomic_t.rst | The documentation wrapper includes the retained atomic_t text |
| Type, word-size and time-constant headers | ktime_t is s64; the selected LP64/CONFIG_64BIT target uses 64-bit words and divisors 1000/1000000 |

The ABI explicitly selects this fixed kernel build contract with no later
overriding compiler flag and empty KCFLAGS. This is not an assertion that
overflowing signed subtraction is defined by ISO C, nor a claim covering an
arbitrary modified Linux build command. The lock contains full semantic, type,
word-size, build-flag and documentation files; it is not a recursive closure of
every file used to compile Linux. No Linux C build is performed here.

For signed mathematical values L and E, first calculate the unbounded
difference D=L-E. If D exceeds S64_MAX, subtract 2^64; if D is below S64_MIN, add
2^64. One correction suffices because D is in [-(2^64-1),2^64-1]. The resulting
signed value N is then divided by the positive unit constant with truncation
toward zero. The result is encoded modulo 2^64.

Subtraction must precede conversion: 1000 ns minus 999 ns is 1 ns, so its
microsecond delta is zero. Converting each operand first would incorrectly
produce one. Likewise, S64_MAX minus -1 first wraps to S64_MIN and then produces
a negative quotient. Wrapping after division would be a different operation.

The difference of two arguments whose raw modular distance is exactly 2^63 is
S64_MIN in either order. Therefore general argument-swap antisymmetry excludes
that antipodal difference; the corpus tests it explicitly. Simultaneous modular
translation of both arguments remains valid throughout the complete domain.

## ABI and HIA source

| Export | Inputs | Return | Divisor |
| --- | --- | --- | --- |
| native_linux_ktime_us_delta_v1 | later:u64, earlier:u64 | raw signed quotient in u64 | 1000 |
| native_linux_ktime_ms_delta_v1 | later:u64, earlier:u64 | raw signed quotient in u64 | 1000000 |

The existing hepta.hia.program.disjoint.v1 profile supplies the ordinary scalar
ABI: parameter codes [1,1], result code 1, two register words, metadata contract
1 and effects(trap), mask 8. There are no imports or buffers. Negative returned
words are ordinary signed quotient data, not errno values.

src/linux_ktime_delta_v1.hepta contains six functions, 20 blocks and 76 textual
IR instructions. Each new public function performs one int.sub.wrap, calls the
corresponding private unit conversion, and returns it. Four complete parent
functions from the fixed 5278-byte linux_ktime_units_v1.hepta are retained by
token-only renaming. The author inverses all four complete bodies and rebuilds
the full original parent module, including its original export header.

The unsigned magnitude conversion handles S64_MIN as the representable u64
value 2^63. Each private division visits exactly 64 bit positions, 63 through
0. Its checked shift retains the original effect contract. No signed machine
division is introduced and no divisor is zero or -1.

The complete pinned compiler source is retained only as .py.txt data. It
provides the source-level interpretation of the u64 code, wrapping subtraction,
unsigned comparisons and checked unsigned shifts. It is not imported or run.
The existing Disjoint toolchain lock remains unchanged. These source facts do
not confer a fresh compiler, gate, ABI-object or stack qualification.

## Independent model and corpus

tests/linux_ktime_delta_v1_reference.py uses signed mathematical subtraction,
one signed-interval correction and Python integer magnitude division. It does
not read HIA results, import compiler helpers, use floating point, or emulate
the HIA bit-by-bit division algorithm.

tests/linux_ktime_delta_v1_cases.py specifies 3314 rows:

| Category | Rows |
| --- | ---: |
| Explicit signed and operation-order boundaries | 40 |
| Cartesian product of 27 signed anchors, both exports | 1458 |
| All 64 bit positions and all-ones interactions | 512 |
| Translated division cuts for both divisors | 792 |
| Deterministic complete-word pair schedule | 512 |

Rows retain complete integer arguments and expected raw words. Duplicate
argument pairs in different named categories remain deliberate independent
coverage labels. No expected value is generated from HIA execution.

The bounded Python text interpreter derives from the exact existing units
interpreter. Only its complete public run method changes from one raw argument
to two; the complete parser, operation evaluator and call-depth/step bounds
remain identical. It interprets HIA source text as Python integers and does not
compile or execute machine instructions.

The planned 12 author/provenance controls and 14 mathematical/interpreter
controls include complete parent and interpreter inverses, exact input modes,
fixed Linux overflow evidence, full-width domain refusal, literal boundary
results, quotient/remainder constraints, modular translation, conditional
antisymmetry, and nine concrete HIA semantic mutants. Malformed text, missing
imports, recursive calls and a nonterminating block loop have explicit refusal
controls. The last is stopped by the original 10000-step per-call bound.

## Reproduction and evidence boundary

The complete explicit project closure is 28 files: 18 pinned upstream/profile/
parent inputs plus ten new leaf files. The source-check driver must snapshot
all 28 before and after, bind complete bytes and modes, record actual reads,
and preserve exact command, authoritative status and full stdout/stderr. Its
execution barrier rejects subprocess creation, native-library loading and
network operations. Compiler-source .py.txt files remain data.

The leaf's source check is the default invocation of
tools/author_linux_ktime_delta_v1.py. Its optional --write mode deterministically
authors only the new HIA, ABI and Linux lock. The two unittest entries are
tests/test_author_linux_ktime_delta_v1.py and
tests/test_linux_ktime_delta_v1_models.py. Use the reviewed aggregate source
driver to retain their full evidence, with python -I -S -B and output outside
the checkout. The driver/request is supplied separately for review.

Interpretation counts are not native calls. Source/model success does not
establish compiler acceptance, object metadata, prelink admission, linked text,
native return observations, stack bounds, clock provenance or integration.
All default-runtime and full-Linux acceptance claims remain unchanged.
