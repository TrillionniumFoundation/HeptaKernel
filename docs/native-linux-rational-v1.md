# Native Linux rational approximation, LP64 version 1

This component translates the complete numeric behavior of the pinned Linux
rational_best_approximation function into HIA. Four u64 scalar words produce a
contiguous little-endian result pair. The retained qualification below covers native HIA/C comparison, exact source
identity, and producer plus independent root saved replay. Default adoption
and full Linux acceptance remain separate, open gates.

## Fixed original and copied divider

The unchanged originals under tests/linux_reference/rational_v1_locked are:

| Upstream path | Bytes | Git blob |
| --- | ---: | --- |
| lib/math/rational.c | 3111 | d2c34e629ee1d246548dd84f276852e237e10a1b |
| include/linux/rational.h | 639 | 33f5f5fc3e36c92ce63787d32d0479b758c7ff6a |

Both belong to gregkh/linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, the fixed Linux 7.3.4 source.
compatibility/native-linux-rational-v1-linux-source-lock.json records their
complete SHA-256 identities and immutable original URLs.

Private rational64_div_u64_v1 copies the complete lcm_div_u64_v1 from
src/linux_lcm_v1.hepta at HeptaKernel commit
36cf255956864e94c83a86ab95d6e43805e4794a. That file is 12355 bytes, Git blob
c7bc47060b5ddad3755ed037ff5b5e29271c920d, SHA-256
46b1e6791a81e85a30b2735881e161ee9f37ff04c036c20a81b011949c940995.
The original 1950-byte function has SHA-256
e13907012f03b3ed55ab1f82ed14df1f8c5f5c338f270dfefa90f84cdd8dac67.
Only the function declaration name changes. The author verifies the embedded
original and complete inverse rename. Reuse transfers source provenance,
not previous native qualification.

## Public ABI

    native_linux_rational_best_approximation64_v1(
        root:mutbuf, n:u64, d:u64, max_n:u64, max_d:u64
    ) -> u64

The disjoint profile parameter codes are [7,1,1,1,1], representing six machine
words because mutbuf contains an address and a length. Effects write and trap
have mask 12. There is one buffer root and no external import.

| View length | Return | Buffer changes |
| --- | ---: | --- |
| 16 through 9223372036854775807 | 0 | Result in offsets 0 through 15 |
| Below 16 or above 9223372036854775807 | 18446744073709551360 | None |

The error value HIA_BAD_SHAPE represents -256 as u64. Length checks precede
arithmetic and target-byte access. Successful output stores numerator at
offsets 0..7 and denominator at 8..15, each u64 little endian. The suffix is
unchanged. Sixteen byte stores allow unaligned roots. No target-buffer load is
present; buffer.len reads view metadata.

The caller supplies a valid owned mutbuf allocation. A claimed length does not
manufacture physical storage. Rejected upper-length descriptors can have
ordinary guarded backing storage. Every accepted view must have exclusively
owned writable backing for its entire declared length; only its first
16 bytes are accessed. No INT64_MAX-sized accepted allocation was exercised. Original C pointer-alias effects are outside this versioned
contiguous pair ABI. Native 32-bit unsigned-long behavior needs separate
implementation and qualification.

## Full-domain numeric semantics

All four complete u64 words are retained, including zero and UINT64_MAX.
The selected C environment uses 8-bit bytes and 64-bit unsigned long.
The original continued-fraction state and short-circuit comparisons are
preserved. Every unsigned addition, subtraction and multiplication wraps at
64 bits, including 2u*t. An ideal globally closest-fraction optimizer is not
substituted for the source algorithm.

The quotient helper gives a=floor(n/d). Therefore a*d <= n <= UINT64_MAX:
that particular product does not overflow, and n-a*d equals n%d.
Other original expressions retain their unsigned wrap semantics.

| Inputs (n,d,max_n,max_d) | Defined original pair |
| --- | --- |
| Any n, d=0, any caps | (1,0) |
| Any n, d>0, max_d=0 | (max_n,1) |
| n=0, d>0, max_d>0 | (0,1) |
| (1,2,0,2) | (1,2) |
| (1,18446744073709551615,1,9223372036854775808) | (0,1) |

In the last row 2*t wraps to zero. Unlimited-precision replacement changes
the result. The full-domain source contract does not claim that all degenerate
or wrapped outputs are positive-denominator, globally closest fractions that
satisfy both caps.

## Defined divisions and termination

Three quotient sites have nonzero paths: the loop checks d, the denominator
cap checks d1, and the numerator cap checks n1. There is no division instruction
or external arithmetic import. The private helper executes 64 rounds with
checked shift indices 63 through 0.

After k processed bits its invariant is
prefix = quotient*divisor + remainder, 0 <= remainder < divisor, and
remainder < 2^k. Before each shift k < 64, so 2*remainder+next_bit fits u64.
This covers full-width divisors; the complete helper is retained.

Without an earlier cap exit, d becomes n%d. Every two Euclidean updates
reduce nonzero d by more than half. Thus 128 updates conservatively bound the
u64 domain. At most 130 helper calls cover the loop quotients and two final cap
quotients. Call depth is two. The ABI gives conservative total instruction and
block bounds from the complete entry CFG and the existing helper's bounds of
1096 instructions and 195 blocks. These source bounds do not replace the
unchanged compiler's metadata, stack and proof gates.

## Author and source checks

tools/author_linux_rational_v1.py provides SOURCE, ABI, EXPORT, EXPORTS,
VARIANTS, HIA_BAD_SHAPE, BAD_SHAPE, generate(variant), and contract(raw).
The source, canonical ABI and canonical source lock are written together only
when all three destinations are absent. --check requires byte-exact
regeneration.

The author checks the whole module: signatures and effects, unique
function-wide SSA definitions, block-local typed operands, every CFG edge's
argument arity and types, terminators, block reachability, all internal call
signatures, exact helper bytes, and absence of recursion or external imports.
An independent raw-wire parser reconstructs the module and requires exact
canonical serialization.

Additional checks bind the length guards and error return, require the guards
to dominate the publish block, verify the three nonzero-divisor paths and
n-a*d remainder, and inspect all 16 little-endian stores. Other buffer
operations and target loads are rejected. The final author additionally binds
the complete module to exactly the correct template or one of three precise
single-site variants. This binds every block signature, incoming edge and
parameter mapping. Twenty structural negative controls include eight guard
edge/parameter bypasses, changed shape admission, lost trap effects, and
altered borrowed helper bytes.

The structurally valid incorrect native-source variants each change one
instruction line:

| Variant | Inputs | Correct pair | Declared wrong pair |
| --- | --- | --- | --- |
| omit-first-semiconvergent | (3,1,1,1) | (1,1) | (1,0) |
| tie-ge | (3,2,2,1) | (1,1) | (2,1) |
| ignore-denominator-cap | (5,3,100,1) | (2,1) | (5,3) |

Each of these three incorrect implementations has an observed distinguishing
native call in the retained acquisition. The author itself does not execute
HIA, original C, or a numerical oracle.

Example source-only verification in the checkout:

    /usr/bin/python3.14 -I -S -B tools/author_linux_rational_v1.py \
        --check --report /absolute/fresh/rational-author-check.json

## Actual qualification and separate counters

The native campaign retains complete full-width inputs, statuses, resident
roots and guards, loaded HIA/C machine text before and after use, compiler and
linker outputs, protected-process receipts, and 42,312 attempt/return events.

| Actual activity | Count |
| --- | ---: |
| Correct HIA, ordinary cases | 7,000 |
| Correct HIA, protected host-memory cases | 49 |
| Correct HIA total | 7,049 |
| Incorrect HIA implementations, one call each | 3 |
| All HIA calls | 7,052 |
| Original-C observation wrapper calls | 7,052 |
| Separate original-entry getter calls | 7,052 |
| Wrapper-observed entries into the original algorithm | 6,858 |

Ordinary cases are 6,652 numeric vectors, 192 geometry cases, 128 short-view
refusals, 24 above-INT64_MAX raw-ABI refusals, and four sequential calls using
retained allocations. Protected cases comprise 16 short-view and 24 high-view
refusals, eight tail placements, and one head placement. Accepted views are
fully backed. Inaccessible-pointer and above-limit probes are explicitly
raw-ABI no-access negatives.

The C wrapper resets an ordinary volatile counter before checking the view,
increments it immediately before its sole call to the unchanged original
algorithm, and is followed serially by a separately counted getter.
The counter is a serial observation mechanism, not a concurrency guarantee.
Refused wrappers therefore contribute to wrapper/getter counts while adding
zero original algorithm entries.

Correct native report:
SHA-256 c1a73b180c30f20144a47ad22b70980931f4bf357981d692d122c2d5f23cbef5,
79,414 bytes. Producer saved replay:
e0f2292ee23328598fd33046eddaaf7aa98b7346f51197c0e2ee18ce7cf8bcfb,
93,254 bytes. Independent root saved replay:
dc79b07178393dd97e8ba096e2323b4bef517b772f3b54ac643f7ded1980656d,
93,259 bytes.

Each saved replay rechecks four complete builds and four export paths,
rejects 62 malformed records, and exercises four execution-blocking probes.
Only the pinned static decoder is spawned. Each makes zero new HIA target,
C wrapper, getter, compiler, or library-load calls.

All four builds have a 6,184-byte body and a 6,192-byte entry-inclusive peak.
The unchanged three-times-peak plus 4,096 rule requires 22,672 bytes against
the original 65,536-byte ceiling. The correct build preserves both subject
compiler outputs and the original proof gate; its complete text is 11,993
bytes and its metadata is 352 bytes. The complete private divider provenance
remains the name-only copy described above.

## Author guard-check repair and frozen evidence

The native acquisition and both saved replays ran against the original frozen
qualification checkout. Its author is 47,430 bytes, SHA-256
2ebee49781b37f479c8ed4c7bbf577b60ac7c99bbef60272c23be6f263f96c5a.

Independent review found that this author's selected-edge checks could accept
extra paths into division blocks, even though the emitted correct HIA itself
retained the required guards. A separate pure-Python regression reproduced
eight accepted rewrites: initialize or advance directly entering step;
two cap edges entering denominator division; denominator division entering
numerator division directly; and three callee block-parameter swaps.

The published repaired author is 50,458 bytes, SHA-256
db4797b21c78e4ed70029935e539caaca6ba08f267d4783419d04eea6d715749.
It admits only the complete correct template and the three exact one-site
variants. All eight prior bypasses are refused, alongside the original
12 structural controls. This repair was tested without a compiler, HIA/C
target, guest, or numeric-oracle call.

The regression proves byte equality of all four complete generated HIA
programs and all four ABI contracts, plus the source lock. Its report is
20,962 bytes, SHA-256
43d7c871686d1d64197cb1e5188cf0b77a01c2345358810a4e5cc20358f4ef96.

The archive preserves the old author and original source snapshots, fixed
author, all regression sources and reports, and original process receipts.
Saved replay remains bound to the frozen old snapshot; replay against the
changed public-author identity is not claimed. No old input hashes or reports
are rewritten to conceal that distinction.

## Retention and remaining integration

tools/retain_linux_rational_v1_evidence.py creates the eight-artifact package
under validation/native-linux-rational-v1-20261228. It preserves every owned
evidence file by content and original path, including both author reports,
case selfcheck and acquisition, reference-lock freeze, correct and incorrect
builds, native observations, both saved replays, original failed clone, first
preflight refusal, and author-fix regression. Full raw unsigned-integer text
is retained unchanged. System tools under /usr remain pinned prerequisites.

The public --verify-archive reader checks every archive member without
extraction, relocation, native calls or original proof-gate reexecution.
Its byte-integrity result is separate from the already completed saved replays.

Original output-pointer alias behavior, native 32-bit unsigned-long semantics,
kernel callers, devices, guest execution, and default-runtime integration are
not qualified here. Full Linux acceptance remains HOLD.
