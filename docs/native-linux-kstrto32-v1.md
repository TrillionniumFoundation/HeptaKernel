# Bounded Linux kstrtouint and kstrtoint in ordinary HIA

## Current state

This is an **unexecuted source candidate** for two 32-bit Linux string
conversions. No new source suite, HIA interpreter run, compiler, decoder,
admission gate, library load, native call, CI action or guest execution has
taken place. The existing unsigned SOURCE14 and signed SOURCE19 cohorts remain
separate, unchanged records. Their passed source observations do not qualify
this new candidate.

The repository context is main
532d2136571a9544d7b6f3cf1c4b5d3147d1436e. Complete, non-truncated current
source and author-tool trees contain the existing kstrtoull, kstrtoll and
kstrtobool leaves and no kstrtouint/kstrtoint source implementation. This
candidate adds only its independent source family. It does not change the
shared native runner, Makefiles, workflows, default runtime or coverage flags.

## Fixed Linux semantics

The source lock fixes Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d and complete selected files from
gregkh/linux. The complete lib/kstrtox.c has Git identity
bac1c057e1b0daade671176d252c0e4a1ae73c89. Its two functions perform these
steps:

* kstrtouint first calls kstrtoull. It propagates any parsing or unsigned64
  overflow error, then rejects a successful value that changes when cast to
  unsigned int. Only an admitted value is stored.
* kstrtoint first calls kstrtoll. It propagates parsing, unsigned64 overflow and
  signed64 range errors, then rejects a successful value that changes when
  cast to int. Only an admitted value is stored.

The complete include/linux/kstrtox.h has identity
b41b9736886ff043f13bceb676e829603f128548. Its kstrtou32 wrapper directly calls
kstrtouint, and its kstrtos32 wrapper directly calls kstrtoint. The additional
complete include/asm-generic/int-ll64.h, identity
a248545f1e18ca3919a3971fa2df23ec09194807, explicitly binds u32/s32 to
__u32/__s32; the pinned UAPI int-ll64 header binds those to unsigned/signed int.
Thus the two specified behaviors also cover those exact Linux aliases on the
fixed target. The aliases do not add duplicate HIA exports.

The lock contains 19 complete Linux files. The original 18 selected files
retain their exact bytes; the additional kernel typedef header closes the
alias evidence. This is a selected semantic/type/errno/test lock, not a claim
to a complete preprocessed Linux include closure.

## Exact ABI

| Export | Parameters | Flattened words | Output |
|---|---|---:|---|
| native_linux_kstrtouint_v1 | captured:readbuf, raw_base:u64, output:mutbuf | 5 | Exact 4-byte little-endian unsigned32 |
| native_linux_kstrtoint_v1 | captured:readbuf, raw_base:u64, output:mutbuf | 5 | Exact 4-byte little-endian signed32 two's-complement bits |

Both exports have parameter codes [6, 1, 7], result code 1, effect mask 14
(read, write, trap), and metadata contract 1. There are no imports. The two
records imply the existing 672-byte metadata layout; this is a source
contract, not an emitted-object observation.

The returned u64 is status: zero on success, 18446744073709551594 for
-EINVAL, or 18446744073709551582 for -ERANGE. It does not carry the parsed
integer. The caller supplies a separately owned mutable output root; all four
bytes are written on success. Every refusal preserves the entire output root,
including any observed surrounding bytes.

Unsigned values must lie in 0..4294967295. Signed values must lie in
-2147483648..2147483647. A successful signed result is published by retaining
its low 32 two's-complement bits. The HIA does not truncate an out-of-range
value into apparent success.

## Bounded capture contract

The input is a stable resident byte view, disjoint from the output. The output
view must have exactly four bytes. Captured length must be 1..4096 and contain
a NUL. The first NUL terminates the string; all later captured bytes are
retained in the caller root and ignored.

The raw u64 radix is retained at the ABI boundary and normalized to its low
32 bits, matching the original unsigned int parameter. Normalized bases
0..16 are supported. Base zero uses the original octal/decimal/hexadecimal
fixup. Base one is included because the pinned implementation accepts a
nonempty all-zero digit sequence. Bases above 16 are outside this wrapper's
supported Linux contract and are refused before input loads. This does not
assert Linux behavior for unsupported radix values.

The unsigned entry permits one leading plus and rejects minus, including
negative zero. The signed entry permits one plus or minus; a leading minus
does not permit a second plus. One trailing newline immediately before NUL
is accepted. Whitespace, repeated signs, a second newline, CRLF and remaining
trailing bytes are rejected.

Output shape, capture extent, supported radix and presence of NUL are checked
before parsing. The preliminary bounded NUL scan is wrapper admission; it is
not a claim about the Linux C implementation's memory-access order. No
missing input bytes are reconstructed.

These are resident supplied-value contracts. There is no from_user copying,
live pointer probing, ownership adoption, hardware access, concurrent mutation
model or default kernel integration.

## Error order and publication

The HIA preserves the original checked unsigned64 accumulation, including a
sticky overflow indicator and private saturation at U64_MAX. Overflow takes
precedence over zero-digit and trailing-syntax checks. Complete syntax is
checked before narrowing.

The signed entry also retains both original signed64 magnitude gates before
its new signed32 gates. This makes the stages explicit: unsigned64 overflow,
trailing syntax, signed64 range, signed32 range, then publication. The unsigned
entry performs unsigned64 overflow, trailing syntax, unsigned32 range, then
publication.

| Input and entry | Status | Reason |
|---|---|---|
| unsigned 4294967295 | 0 | UINT32_MAX is included |
| unsigned 4294967296 | -ERANGE | Successful unsigned64 parse does not fit unsigned32 |
| either 4294967296! | -EINVAL | Complete syntax fails before 32-bit narrowing |
| either 18446744073709551616! | -ERANGE | Unsigned64 overflow precedes trailing syntax |
| unsigned -0 | -EINVAL | Minus is outside unsigned grammar |
| signed -0 | 0 | Publishes four zero bytes |
| signed -2147483648 | 0 | INT32_MIN is included |
| signed -2147483649 | -ERANGE | Successful signed64 parse does not fit signed32 |
| signed -2147483649! | -EINVAL | Trailing syntax precedes signed32 narrowing |
| signed -+1 | -EINVAL | Only one sign is consumed |

All admission and range checks precede the first store. Publication comprises
four ordered byte stores, with no claim of hardware-atomic four-byte update.

## Source reuse and complete derivation

The unsigned parent HIA is
a87252559eed7a75df1cb85fc1a9c509abd03924; the signed parent is
11b607515db47e0d8a22a383c1922107e8e9b145. They are read as immutable complete
files. The two new public parsing functions preserve their respective parent
grammar, accumulation and error ordering. Output shape and publication width
are four bytes, and explicit final range blocks admit only unsigned32 or
signed32 values.

The NUL scanner, indexed byte reader and ASCII digit decoder are complete
parent functions changed only by private-name renaming. The unsigned and
signed radix functions retain their distinct one-sign grammar. Both parent
programs have full exact reconstruction proofs: six edits from the signed
whole program produce the combined candidate, and six edits reconstruct the
complete unsigned projection from the unsigned whole program.

The text has seven functions, 90 blocks and 378 instructions. A static scan
finds 595 function-local SSA definitions without reuse. The longest public
signature is five flattened words; internal call depth remains at most three
frames. The candidate is 27,284 bytes and 484 lines, within the inherited
32,768-byte and 512-line text-interpreter limits. These are static source
facts, not compiler or stack qualification.

The typed interpreter is derived from the published signed interpreter
ded39232756db9f831060b54c5d5859d4e7cec0d in six explicit changes. It declares
the two exports and seven exact signatures/call graph, applies root checks to
both public entries, and records both parser traces. Original instruction
semantics, source-size limits, per-entry fuel, checked loads/stores, SSA checks
and three-frame bound remain intact. No new instruction or relaxed parser
rule is introduced.

The author pins 23 data files: 19 Linux files, the unchanged ordinary Disjoint
profile lock, and complete unsigned-HIA, signed-HIA and typed-interpreter
parents. With nine component files, the planned source inventory is 32 files.
No actual preparation or functional read census is claimed yet.

## Independent reference, inputs and planned controls

The independent Python reference uses arbitrary-precision whole-token integer
conversion, original error order and explicit 64-bit-then-32-bit range
checks. It does not import the HIA author, typed interpreter or any native
runner. Its ASCII digit helper and argument cloning remain complete parent
functions; output results are exact four-byte values.

The input corpus contains a statically calculated 18,670 rows: 9,330 unsigned
and 9,340 signed. It preserves raw high-bit radix aliases, all-octet inputs,
all supported radix boundaries, 32-bit and 64-bit threshold values, sign and
tail grammar, first-NUL suffixes, output-shape refusals and bounded capture
extents. The 110 separately specified literal facts comprise 50 unsigned and
60 signed rows. Their eight source offsets plan 880 full-root observations.

Twenty-two source controls are prepared, covering complete source identities,
two ABI records, whole-parent inverses, the full corpus, literal facts, original
overflow/saturation, radix grammar, high-bit aliases, admission-before-load,
first-NUL behavior, a short-alphabet Cartesian product, bounded fuel, malformed
source refusal, exact four-byte publication and the signed/unsigned
intersection.

Sixty-two explicit function-scoped semantic mutations each have one fixed
witness. They cover grammar, original checked accumulation, error priority,
new range boundaries, publication and raw-radix handling. Two witnesses
specifically observe private saturation state and are identified as private
trace controls; they do not claim a different public errno. The scan-bound
mutation expects an actual checked interpreter refusal. All other semantic
witnesses require a complete-root or returned-status difference. Sixteen
separate malformed-source controls exercise parser refusals.

The five original observation lists are retained:
CORPUS_OBSERVATIONS, GOLDEN_OBSERVATIONS, PROPERTY_OBSERVATIONS,
MUTANT_OBSERVATIONS and PARSER_OBSERVATIONS. The planned isolated source runner
writes actual lists and counters directly through Python JSON with full-width
integers, complete stdout/stderr, and whole source snapshots. Calls need not
equal returns because the controls intentionally include fuel and checked-load
refusals. Source offsets are interpreter observations and do not constitute
physical native-alignment credit.

The original unsigned14 and signed19 suites are not imported or rerun by these
controls. Full source execution, its actual input/read/module census and all
observation counts remain pending root review and one separately authorized
source request. Ordinary object/native qualification, if later requested,
requires its own exact source/tool closure and admission/stack review.
