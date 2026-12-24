# Bounded paired Linux bitmap binary operations, version 1

## Status and scope

This is an unexecuted source candidate for eight ordinary HIA exports: AND,
OR, XOR and ANDNOT, each with an explicit 32-bit or 64-bit unsigned-long
value profile. Static text and independent integer checks are preparation
evidence only. No Python source test, typed interpreter, compiler, machine
code, guest or kernel integration has been run for this candidate.

The selected Linux baseline is gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The complete selected definitions
come from lib/bitmap.c (Git  ed685127a1073b175f8a15352b59749b790dd8d4)
and include/linux/bitmap.h (Git 7df1573a409c3c4959d119c337672965e27d5102).
The source lock contains 23 complete Linux files and 14 exact definition
texts, including the four generic functions, four public wrappers and six
size/mask macros. It records the selected version's behavior rather than
assuming all four operations share a tail or return-value convention.

This leaf can support future bitmap consumers. It does not complete Linux
lib/bitmap, cpumasks, a kernel boot path, a native ABI qualification, or a
32-bit machine execution profile.

## Explicit captured-pair interface

Every export has this HIA signature:

```text
(readonly_pair: readbuf, raw_nbits: u64, raw_right_offset: u64,
 independent_output: mutbuf) -> u64
```

The ordinary ABI codes are [6, 1, 1, 7], flattened to six words: pointer and
length for each view, plus two scalars. The declared effects are read,
write and trap (mask 14). There are eight exports, no imports, and 2,592
bytes of expected metadata under the unchanged ordinary Disjoint profile.

This is an explicit captured wrapper, not the original C three-pointer
signature. The left bitmap starts at pair offset zero. The right bitmap
starts at the complete raw u64 offset. Read-only slices may overlap.
Output occupies an independent allocation; Python admission rejects an
output root that aliases the input root. Every observation preserves and
compares both complete allocation guards, the whole input carrier, all
output bytes, and the output suffix beyond the selected complete words.

Each logical bitmap and the output capture are limited to 4,096 bytes.
The read-only pair carrier admits up to 8,192 bytes so it can contain two
complete 4,096-byte bitmaps. This does not reduce the per-bitmap bit limit
or raise the individual bitmap cap. The maximum nonzero size is 32,768 bits.

Both profiles normalize raw_nbits to its low 32 bits, matching the fixed
unsigned-int parameter. raw_right_offset remains a full u64. High offset
bits must not silently alias a low offset. The 32/64 distinction controls
the complete-word extent and tail masks; it is a numerical layout profile.

## Admission order and rejection

The source performs these checks in order:

1. Output capture length must be at most 4,096 bytes.
2. Pair capture length must be at most 8,192 bytes.
3. Normalize the bit count to low 32 bits.
4. A zero count succeeds without a load or store. It ignores the right
   offset and requires no complete word, after both capture caps passed.
5. A nonzero count must be at most 32,768.
6. Compute N = ceil(nbits / word_bits) * (word_bits / 8) in u64.
7. Require N <= output length and N <= pair length for the left slice.
8. Require right_offset <= pair length before subtraction.
9. Require N <= pair length - right_offset.

The subtraction order prevents wraparound from admitting a huge right
offset. A partial last word still requires all four or eight bytes of
input and output extent. Any failed admission returns
18446744073709551594, the u64 representation of -EINVAL, and changes no
input or output byte. Cap and extent refusals belong to this captured
wrapper and must not be attributed to the unrestricted upstream C ABI.

## Operation-specific Linux values

| Operation | Bytes written on success | Partial last word | Return |
| --- | --- | --- | --- |
| AND | N complete-word bytes | Bits at and above nbits cleared | 1 iff a selected result bit is nonzero, otherwise 0 |
| ANDNOT | N complete-word bytes | Bits at and above nbits cleared | 1 iff a selected result bit is nonzero, otherwise 0 |
| OR | N complete-word bytes | All complete-word source bits retained | 0, the wrapper convention for C void |
| XOR | N complete-word bytes | All complete-word source bits retained | 0, the wrapper convention for C void |

ANDNOT complements each source byte within eight bits. XOR uses
(a OR b) - (a AND b), an exact byte identity with no borrow or overflow.
OR and XOR process all N bytes, including bits beyond nbits in a partial
word. AND and ANDNOT process the active bytes, mask the partial byte, then
zero-fill the rest of the required final word. Their values and complete
written buffers match Linux; their byte-load trace is not claimed to
replicate the C compiler's word loads. Full input word extent is still
required before any operation.

Zero bits return zero for all eight exports and perform no access.
A valid AND or ANDNOT result of one is a success, not a refusal. Tests
distinguish refusal by the independent required-extent result and exact
return value, never by truthiness.

## Source shape and unchanged execution bounds

The HIA has eight functions, 120 blocks and 612 IR instructions in 750
lines. Function-wide SSA names are unique. No function has more than the
existing 32 blocks, and no block exceeds 16 IR instructions.

The typed interpreter preserves the original 65,536 instruction and
8,192 block budgets. Source text remains below 65,536 bytes and 1,024
lines. No compiler, runtime profile, native function or default dispatcher
is changed. Conservative bounds derived from the actual control flow are:

| Operation, either word profile | Instructions | Blocks |
| --- | ---: | ---: |
| AND | 49,265 | 4,119 |
| OR | 45,101 | 4,107 |
| XOR | 53,293 | 4,107 |
| ANDNOT | 53,362 | 4,119 |

These are static upper bounds, not measured interpreter or native results.
The controls additionally check exact path-cost formulas after execution.
For a successful nonzero call let F=floor(nbits/8), R=(nbits%8 != 0),
P=N-F-R. OR costs 43+11N instructions; XOR costs 43+13N.
AND costs 59+12F+15R+5P; ANDNOT costs 59+13F+16R+5P.
OR/XOR use N+10 blocks; AND/ANDNOT use N+13. Zero uses 15 instructions
and four blocks. The short-fuel controls deliberately stop before stores
and retain the resulting calls/returns difference.

## Independent evidence and planned controls

The reference computes each result bit directly, with operation-specific
tail rules. It does not interpret HIA or call the production author.
A separate word-level integer calculation checks the fixed literals and
selected properties. The finite corpus produces complete captured bytes
and full raw scalar arguments without consulting the reference.

The candidate contains 20 named controls and the following planned raw
streams. These counts must be replaced by actual observations in a later
qualification; they are not completed tests.

| Stream | Planned rows |
| --- | ---: |
| Original finite corpus | 4,640 |
| 192 fixed literal vectors at eight offsets | 1,536 |
| Boundary and algebraic properties | 9,056 |
| Scoped semantic mutations | 160 |
| Parser refusals | 32 |
| Python, strict observer, pin and fuel refusals | 476 |

The corpus retains 580 original labels per export. It includes low32
aliases, huge full-u64 offsets, zero counts, every complete-word boundary,
overlapping read-only slices, short extents, exact and excessive capture
caps, and maximum 32,768-bit inputs.

The byte property covers all 256 left byte values against four right
patterns: zero, all ones, the same byte and its complement. Across eight
exports this contributes 8,192 rows. Its offset is
(left_value + pattern_index) % 8. This is not an assertion that all 65,536
byte pairs or every pair at every alignment were enumerated.

The 160 whole-source mutants change only a named function and an exact
unique text fragment. Their witnesses check wrong values, whole output
buffers or an explicit checked-load refusal. The 32 parser texts exercise
the scoped grammar and type limits. Strict observation checks reject
bool/float substitutions, malformed argument containers, noncanonical
hex, empty dictionary/string substitutes for lists, altered root spans,
and wrong complete trace counts. Python scalar validation uses exact int
types, including arguments whose expected integer value equals False.

The static expected VM census is 193 parses, 15,416 calls and 15,400
returns. The difference of 16 is intentional: eight short instruction-fuel
calls and eight right-remaining mutant load refusals. Actual counters are
always recorded unchanged, including any different failure outcome.

## Complete derivation and reproducibility

There are 40 declared source files: eleven component files and 29 pinned
data inputs. The 29 inputs include 23 complete Linux files, the existing
toolchain lock, three complete parent Python files, 192 literal vectors
and the typed-interpreter inverse. The documentary file is included in
the declared snapshot; a later outer audit measures functional reads
separately.

The typed interpreter is derived from the bitmap bulk parent by five
whole-text edits. The author uses three, and the controls use three.
Every proof stores exact old/new spans, positions, whole parent/candidate
identities and reversible order. Five typed helpers, eight author helpers
and six control helpers are preserved verbatim. Existing bulk/range
files are unchanged; the complete parents are fixtures at new paths.

After an independent outer PREP has admitted all frozen files, an operator
can review the following source-only commands. They are documented here,
not executed by preparation of this candidate:

```sh
python3 -I -B tools/author_linux_bitmap_binary_v1.py
python3 -I -B tests/test_linux_bitmap_binary_v1.py --output /absolute/fresh/evidence-directory
```

The output directory must be fresh, canonical, absolute and outside the
source root. The controls retain all six original JSONL streams, complete
before/after source snapshots, exact method outcomes and the interpreter's
unmodified counters. Any outer execution must use a separately reviewed
request with fixed inputs, audit policy and budgets. No machine-code or
full-subsystem qualification follows from static or source-only evidence.
