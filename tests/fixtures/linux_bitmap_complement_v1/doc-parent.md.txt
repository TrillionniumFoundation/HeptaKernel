# Bounded Linux bitmap bulk operations, version 1

This candidate supplies six independent HIA exports: bitmap_zero, bitmap_fill,
and bitmap_copy for numeric unsigned-long widths 32 and 64. It is an unexecuted
source candidate. It does not change existing source files or register a
component in the shared runner.

## Exact Linux basis

The upstream source is gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The complete include/linux/bitmap.h
blob is 7df1573a409c3c4959d119c337672965e27d5102. The lock contains all
22 selected complete Linux files, their modes and hashes, and ten exact
definition spans with source line numbers. It includes ALIGN, its typeof-based
unsigned-int implementation, BITS_PER_BYTE, the 32/64 width definitions,
small_const_nbits, and the generic byte memory definitions.

All three Linux functions take unsigned int nbits. Both numeric profiles use
the low 32 bits of the supplied raw u64 value. The profile only changes the
complete unsigned-long storage extent:

    ceil(low32(nbits) / word_bits) * (word_bits / 8)

The original bitmap_size rounds through unsigned-int ALIGN arithmetic. This
wrapper admits nonzero low32 counts only through 32768, so that addition cannot
overflow on admitted inputs. Huge counts whose original C rounding wraps are
explicitly outside the bounded domain.

Linux zero and fill change all bytes through the complete word boundary;
copy copies those bytes without masking the last word. Bytes beyond that
extent remain unchanged. The constant-size branch and the runtime memory
branch have the same byte results for admitted positive counts. The
small_const_nbits macro excludes zero.

## Stable captured-byte contract

zero and fill receive a mutable destination and one raw u64 count. copy
receives an immutable captured source, an independent mutable destination,
and one raw u64 count. Each supplied view is at most 4096 bytes. The source
and destination of copy must have disjoint roots.

View-size admission happens first. A normalized zero count then succeeds
without loading or storing a byte, including when the view is empty.
For a nonzero count the implementation checks the bounded count, the complete
destination extent, and the complete source extent for copy, before writing.
A failed admission returns the u64 representation of -EINVAL and leaves
the entire destination unchanged. A successful call returns zero.

These status returns are wrapper behavior; the Linux helpers return void.
The claim concerns stable resident byte views, not invalid C pointers,
concurrent access, page faults, overlapping memcpy, device memory or atomic
publication. The two numeric widths do not claim that a 32-bit native ABI
has been executed.

## HIA, ABI and explicit bounds

The source has six functions, 52 blocks and 232 instructions, no imports
and no calls. zero/fill use parameter codes [7,1], three flattened words,
and write/trap effects (mask 12). copy uses [6,7,1], five flattened words,
and read/write/trap effects (mask 14). All results are u64. One object with
six export records needs 32 + 320 * 6 = 1952 metadata bytes.

The typed interpreter is derived from the actually published find-bit source
interpreter. Five complete position edits reconstruct the candidate and
reverse exactly to ebb3709c44e5245bb4cbdc3f88d75831c71b10e0. Its ordinary
instruction/block limits remain 65536/8192, maximum source size 65536 bytes,
maximum source lines 1024, maximum 32 blocks per function and 16 instructions
per block, and one active call frame. No opcode or execution capability was
added. The copied author retains its existing helpers and independently
checks complete HIA and ABI byte equality, pins, grammar, unique SSA and
the unchanged Disjoint toolchain profile.

For a nonempty admitted extent N, zero/fill take exactly 30+4*N instructions
and N+6 blocks, with N stores and no loads. copy takes exactly 37+5*N
instructions and N+8 blocks, with N loads and N stores. At N=4096 these are
16414/4102 and 20517/4104, respectively. Empty calls take 11/3 for zero/fill
and 15/4 for copy. All fixed shifts are 2, 3, 5 or 6.

## Independent observations and refusal controls

The oracle uses mathematical division and complete immutable byte
concatenation. It imports neither HIA nor the text VM. The corpus preserves
all raw u64 carriers and contains 3006 planned cases: 480 for each zero/fill
export and 543 for each copy export. Inputs include zero and nonzero high32
aliases, complete and short word extents, unmasked tails, 4095/4096/4097-byte
views and bounded-count rejections.

There are 144 fixed eight-field literal rows. Each is planned at offsets
0 through 7, producing 1152 golden observations. A separate exhaustive
first-byte campaign covers all 256 byte values at every offset for every
export. Each observation includes complete source/destination allocations
and both guards. Every source load and destination store is counted and
checked against the independently expected full-byte result.

The 20 new methods additionally cover 70 function-scoped semantic mutations,
32 parser refusals, low32 aliases, whole-word tails, exact instruction costs,
idempotence, copied-byte identity, strict Python scalar/view/alias handling,
JSON bool/float field substitution, empty list-container substitutions,
source pin drift, and six intentionally too-short instruction budgets.
The observer requires exact integer types and exact list containers; Python
bool equality does not establish an integer match.

The planned six observation streams are corpus 3006, goldens 1152,
properties 12724, mutants 70, parser-refusals 32, and
python-observer-pin-refusals 192. The planned interpreter counter accounting
is 103 parses, 16976 calls and 16970 returns: the difference six comes only
from the six explicit instruction-fuel refusals. These are static counts,
not execution results.

## Reproduction and present qualification

The complete candidate bundle contains 39 source/data files. The single
toolchain lock is unchanged; all other paths are new. It includes the full
find-bit author, VM and controls as immutable text fixtures and all three
complete forward/reverse transformation records. Six controls I/O/text
helpers are preserved verbatim. The 20 methods are new qualification and
do not inherit a pass from their parent source.

After a separately reviewed preparation step installs and verifies every
file, the source entrypoint is:

    python3 -I -S -B tests/test_linux_bitmap_bulk_v1.py --output ABSOLUTE_FRESH_OUTPUT

The staging runner must supply the approved interpreter path and source
root. This line is an explanation of the CLI, not an issued execution
request. A complete PREP/auditor/exact envelope and root release are still
required before execution. No project process, interpreter campaign,
compiler, decoder, gate, native load/call or guest was run while creating
this candidate.

The overall Linux lib/bitmap and cpumask work remains incomplete. This
candidate is a bounded byte-operation leaf, and does not close the existing
Linux source-family obligations or alter their statuses.
