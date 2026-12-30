# Fixed Linux UCS-2 comparison — R2 readonly-alias source candidate

This module prepares only **ucs2_strncmp** from Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The HIA source, exact original files,
typed author, independent model, manual literals and source interpreter are
provided for review. This R2 candidate retains the exact R1 HIA algorithm and
adds read/read aliasing to the contract and the prepared source observations.
The complete R1 twelve-file snapshot remains unchanged in its separate directory.
Preparing these files performs byte checks and Python AST parsing only. **The author, model, source interpreter, compiler, original C and
native subject have not been run for this new component.**

The separate frozen ucs2-v1 module is unchanged. That module's five APIs and
qualification records remain separate. ucs2_strscpy, including WARN_ON_ONCE and
its global diagnostic state, is outside this component. All five platform-stopped
streams remain stopped; no stopped code or qualification is continued here.

## Fixed source and gap evidence

The complete original
[lib/ucs2_string.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/ucs2_string.c)
is retained unchanged, Git blob 1f7dd4eb640a873e32fac47494cacc3a0823f579.
The complete declared
[include/linux/ucs2_string.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/ucs2_string.h)
is retained unchanged, Git blob c499ae809c7d991cca9e9ed652167f4d89e8e700.
The source lock binds the complete files and the exact 251-byte comparison
function region at byte offset 2256, SHA-256
b15b909ca544e8e0b3cae8745cd2c9f9a9a4602c79154685b16e4c9099f39f35.

The actual main-ref read for preparation returned
ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19. Its complete src subtree contained
655 entries with truncated=false and no UCS2/UTF16/Unicode path. The separately
retained repository code search for ucs2_strncmp returned zero matches. The
already prepared ucs2-v1 slice explicitly excludes comparison. These are fixed
preparation observations, not a claim that a later main remains unchanged.

The snapshot is independent and has no .git directory; it is not represented as
a complete clone. Ancestor AGENTS.md paths were checked before creation.
The complete original source GETs, fixed tree response, code search and source
donor reads are retained under terminal-provenance.

The original definition is exported and declared in the fixed header. This
preparation does not invent a production caller or execute any caller. An
upstream default-branch search also found later KUnit code, but that code was
not substituted for the fixed version or treated as an executed original test.

## Actual original return values

The fixed declaration is:

    int ucs2_strncmp(const ucs2_char_t *a, const ucs2_char_t *b, size_t len);

The header defines ucs2_char_t as u16. The original first checks len==0, then
returns -1 for *a<*b, +1 for *a>*b, and 0 for equal zero. Equal nonzero units
advance both pointers and decrement len.

**The original returns exactly -1, 0 or +1. It does not return a numerical
difference between code units.** Literals compare 1 with 65535 in both directions,
and repeat this distinction after an equal prefix. Those differences have
magnitude 65534, while the expected result remains one of the three branches.

The selected source interpretation is LP64: u16 has 16 unsigned bits, int has
32 bits, and size_t has 64 bits. All u16 values fit in the promoted int, so
comparisons preserve their unsigned16 value ordering. There is no signed16
interpretation or subtraction overflow.

## Versioned caller-owned view ABI

| Export | Logical arguments | Physical words | Effects | Result |
| --- | --- | ---: | --- | --- |
| native_linux_ucs2_strncmp_v1 | left:readbuf, right:readbuf, raw_count:u64 | 5 | read, trap | u64 |

Each source contributes an address and its full byte length. Both complete view
lengths must be even and in 0..INT64_MAX; the largest admitted even length is
9223372036854775806. There is no arbitrary small production-size ceiling.
raw_count retains all 64 bits and counts complete code-unit comparisons.

A normal original result of -1 is represented as u64 18446744073709551615.
Normal 0 and +1 remain 0 and 1. No intermediate u32 conversion is applied.
The bounded adapter's refusal is u64(-256), 18446744073709551360, which is distinct
from all normal results.

Both complete metadata-admitted views must actually be resident. Their enclosing
storage remains allocated, stable and readonly for the call. The two views may
be identical, have the same base with different lengths, or overlap in either
direction within a single allocation. Every logical view keeps its own boundary:
bytes resident elsewhere in a shared allocation do not extend a shorter view.
Every enclosing-backend byte remains unchanged. The module does not allocate,
transfer ownership, normalize strings, interpret surrogate pairs, or recover
from faults.

The fixed disjoint.v1 profile permits read/read sharing. Its
[toolchain lock](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19/compatibility/hia-link-disjoint-toolchain-lock.json)
is Git blob a4b8a2a59ba99c11187cd93c8b0ca402088cd28f, and the matching
[profile document](https://github.com/TrillionniumFoundation/HeptaKernel/blob/ed7d1a9f51fe63c6e2d94b644ffe74bee24b7c19/docs/native-hia-static-disjoint-views.md)
is Git blob 2848703d2a02dd25efbdc20f676b396ce29385ce. Their separation
condition applies to mutable views. This component has no mutable argument.
R1's extra physical-disjointness restriction came from the inherited observation
framework and did not cover all defined original readonly alias calls. R2 removes
that restriction without modifying the HIA source or its arithmetic.

The original C still requires valid u16 pointers and stable readable storage.
The HIA byte-view representation, joint availability checks and precise source
trace are adapter rules; read/read alias support does not assert identical
compiled read order, alignment requirements or machine memory instructions.
Caller integration and any future original-C bridge remain unqualified.

HIA reads explicit little-endian byte pairs and accepts byte-aligned views,
including odd physical offsets inside enclosing roots. This is a representation
choice of the adapter. It does not make an unaligned u16 pointer valid for the
original C function. Any future original-C reference must use a reviewed aligned
bridge or explicitly restrict its direct-call domain; no such C execution is
claimed here.

## Ordered admission and early termination

Both source shapes are checked before any data access, including raw_count=0.
Thus an odd byte length or a length above INT64_MAX is refused even with zero
count. With valid shapes, zero count returns zero without reading either source.

For each required comparison, the adapter first verifies that the next complete
unit exists in **both** views. It then loads the left unit's low/high bytes and
the right unit's low/high bytes. A missing unit is an adapter refusal, not an
implicit zero. For example, left=[A], right=[A,0], count=2 is refused at the
second required pair; the right zero cannot supply the missing left unit.

The adapter does not pre-scan the strings and does not require count*2 bytes in
both views. In fact it never computes count*2. For left=[A], right=[B,0] and
count=U64_MAX, the first mismatch returns -1 without requiring another left unit.
Equal zero similarly stops before later tails. If count is exhausted after
equal nonzero units, no next pair is checked or loaded.

This pairwise admission order is a safety contract of the owned-view adapter.
The original C relational expressions have no fixed left-versus-right operand
evaluation order and may read units repeatedly. Over stable readonly roots,
these details do not change the original result. The source trace records the
HIA's explicit byte loads; it does not claim identical C or compiled load
instruction order, counts or access granularity.

## Exact comparison and bounds

A code unit is the unsigned value low_byte | (high_byte<<8). A low zero byte in
0x0100 is not a string terminator. Values such as 0x8000, surrogate units and
noncharacters are ordinary unsigned16 values. There is no bytewise lexicographic
comparison, Unicode canonical equivalence or case folding.

Let L and R be the two view lengths divided by two, N=raw_count, and
P=min(N,L,R). At the loop check for index i, every earlier compared pair was
equal and nonzero. The corresponding original state has pointers advanced by
i units and remaining count N-i. HIA's i<N is therefore the original count
test. Unequal pairs and equal zero take exactly the original return branch.

A required load satisfies i<L and i<R. Consequently 2*i+1 is less than both
even byte lengths, and byte-index arithmetic fits u64. A continuing increment
has i+1<=min(L,R)<=2**62-1, so it cannot wrap. At most P pairs are loaded;
one further decision either returns at the count bound or rejects a missing pair.

The conservative source-interpreter bound is 64*(P+1)+128 instructions, at most
4*P byte loads, at most 2*P loads through each logical view, and zero stores.
A shared physical backend can receive all 4*P loads; with separate backends each
receives at most 2*P. These are separate logical and physical count statements. Metadata
refusals have a separate 128-instruction bound with zero loads. These use
mathematical integers and are derived from the actual views; they are not a
small input cap. Maximum accessed offsets are separate from total load counts.
The maximum internal call depth is three. Native stack usage remains unmeasured.

## Strict author and independent observations

The module has one public wrapper and two private helpers. The typed author
accepts exactly the complete correct source and three complete declared
single-point incorrect templates. Only the correct template may produce the
public ABI contract. All instructions, constants, function signatures, block
parameters and CFG edges are covered by that full-template binding.

Four complete typed parser definitions and the nested instruction-dispatch
function are retained byte for byte from the separately reviewed UCS2 source
framework. Both complete donor files and the exact regions are pinned locally.
Framework reuse does not inherit this component's qualification. The author
also checks function-wide SSA uniqueness, block-local operands, typed edges and
calls, fixed view origins, reachability, nonrecursion, at most 16 instructions
per block and at most 16 physical parameter words per block.

The independent model uses immutable unsigned-LE16 tuples and finds the first
unequal or zero pair in a bounded zipped prefix. It does not import the author
or interpreter. Thirty-four hand-authored ordinary literals plus two raw
metadata refusal literals retain exact decimal counts/results. The deterministic
catalog adds ordering boundaries, long equal prefixes, unequal available lengths,
unaligned views and ignored enclosing-root tails. Metadata-refused oversized
lengths never stand in for actually allocated large admitted roots.

Three declared incorrect witnesses are prepared:

| Variant | Input | Correct | Deliberately incorrect |
| --- | --- | --- | --- |
| count-low32-only | [1] vs [2], count=2**32 | -1 | 0 |
| unit-high-shift-zero | [0x0100] vs [0x00ff], count=1 | +1 | -1 |
| zero-test-inverted | [0,1] vs [0,2], count=2 | 0 | -1 |

The source interpreter retains every load in a ten-byte record: logical-view tag,
64-bit little-endian relative offset and byte value. Tags 0 and 1 identify left
and right views, not distinct physical allocations. Each call also records the
view's actual Allocation identity, bytearray identity, base offset and length.
The absolute byte for reconstruction is that physical backend at base plus the
trace-relative offset. Logical before/after projections are retained, and a
separate physical before/after list deduplicates actual backends. A shared backend
appears once in that list and both logical mappings carry the same object IDs.
All complete physical storage remains unchanged and no store is permitted. For the correct source, it verifies
the exact required pair sequence and early-stop point. Incorrect templates
still enforce shapes, residency, bounds and ordered byte values; their deliberate
changed behavior must match the exact wrong witness and differ from the model.

An eight-call reuse schedule keeps the same two Python bytearrays with three
explicit equal-length caller repairs. It covers early mismatch, equality, a
later mismatch, ignored tails and required-pair shortage. It is a prepared
source-level schedule, not a native memory-reuse observation.

Sixteen additional hand-authored readonly-alias cases are prepared separately.
Each creates exactly one Allocation and one bytearray; the same Allocation is
passed for both logical views. The evaluator explicitly checks object identity
before and after the call, the single deduplicated physical snapshot, both view
mappings, full backend preservation, literal return and exact inspected-pair
count. It does not use two equal-content copies as alias evidence. The independent
oracle receives immutable value snapshots only and remains separate from these
actual backend checks.

The prepared cases cover identical views, empty and nonempty count zero,
left- and right-overlapping slices, full u64 and high-32-bit counts, differing
logical lengths on one base, an empty view at physically resident NUL bytes,
odd-offset LE16 byte overlap, early NUL with a longer shared view, and metadata
refusal before any source load. Short-view cases deliberately retain further
bytes in the physical backend; those bytes cannot satisfy a missing required
logical unit. The oversized metadata case is rejected and makes no claim of a
huge resident allocation. None of these prepared alias source calls has yet run.

## Stage boundary

All sources are submitted for root review before any author/model/interpreter
run. No C compiler, HIA compiler, original C function, native subject, decoder,
guest, timer or Git ref/tree/commit operation is performed during preparation.
The immutable ucs2-v1 fourteen-file snapshot remains unchanged. No strscpy
implementation or diagnostic-state contract is introduced.
