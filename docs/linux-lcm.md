# Linux lcm and lcm_not_zero

This source component supplies two Linux unsigned-long numeric operations under
the existing x86-64 LP64 HIA profile. It was selected after inspecting the complete
current src, compatibility, tests, docs and validation directory inventories at
a43fcaae18194b718ebb8ac2f48f1735a54db482. No LCM-named component was present;
the existing GCD source exports only gcd. The existing bitmap predicate component
and its recorded30330 attempts/30282 returns/48 expected traps are retained and
are not reimplemented.

## Delivered behavior

- lcm returnszero when an operand iszero. For positive operands it divides
  left by the exact GCD, then multiplies by right modulo2^64.
- lcm_not_zero keeps the original lcm-result check and b ?: a fallback.
  Exactly-one-zero therefore returns the other complete word; both-zero returnszero.
- Mathematical overflow follows the unsigned Linux result. No saturation,
  additional refusal status or unsigned32 truncation is introduced.

Both exports have signature (u64,u64)->u64, trap effect8 and two machine
argument words. They have no pointer/view preconditions, imports or memory
operations. A private GCD helper preserves the entire existing function body
byte forbyte after changing only its declaration name. Its existing mathematical
source proof is reused; no historical native qualification is invented.

The complete fixed Linux lcm.c/lcm.h/gcd.c/gcd.h files, source relationship,
reference-name/storage transformations, ABI and new source proof are retained.
The source proof explains why a nonzero-input LCM cannot wrap exactly tozero:
its lowest set-bit index is max(v2(a),v2(b)), at most63.

## Independently checkable finite fixture

| Group | Ordered input pairs |
| --- | ---: |
| All values0..255 against each other |65536 |
|190 exact word-edge values against each other |36100 |
| Odd factors1..31 with fitting common shifts0..63 |15445 |
| Consecutive words descending from MAX |1024 |
| Fixed64-bit XOR/shift sequence |4096 |
| Total |122201 |

Each pair calls both exports. The completed native run returned from all 244402
calls. The fixture
compares against the complete pinned Linux numeric bodies and an independent
Euclidean-GCD oracle using an exact unsigned128 a*b before division. All65536
small pairs additionally use an ascending-multiples oracle with no GCD formula.

The fixture counts expected overflows, zero pairs, exact group sizes, reference
checks and all native attempts/returns. It prints one deterministic JSON line
only after every check succeeds. Explicit checks remain enabled with NDEBUG.
A mismatch exits1 with the operation, inputs and differing values. The result
fingerprint binds case order and actual return words; it is not described as a
cryptographic custody digest.

Before candidate execution, an independent JavaScript BigInt calculation and
complete text/hash relations predicted 21608 mathematical overflows, 890
zero-operand pairs, 2 both-zero pairs, 69597 coprime pairs and a maximum of 54
Euclidean remainder steps. Seven explicit wrong formulas have distinguishing
finite witnesses. The original fixture plan and expected stdout remain preserved
as pre-execution predictions. The actual native output now matches every byte
of that 336-byte expected line.

## Actual qualification

Two original compiler invocations both exited 0 with empty stderr and identical
5248-byte objects. The complete canonical object check accepted both scalar
exports, all 3811 machine-code bytes and all 672 metadata bytes. The metadata
matches the pre-execution prediction byte for byte. Each public ABI wrapper is
59 bytes; no import or external relocation is present.

The unique native request subsequently completed in original tool chunk
`053a98`, exit 0. It performed one GCC build (0.217426 seconds) and one native
invocation (0.165971 seconds). Both stderr streams and GCC stdout were empty.
All original command and final ownership closures were closed, with no signals
or reaped children. There were no retries, new HIA compilations or guest calls
during this native stage.

| Actual observation | Count |
| --- | ---: |
| Ordered input pairs | 122201 |
| HIA export attempts and successful returns | 244402 each |
| Pinned Linux reference comparisons | 244402 |
| Independent exact-arithmetic comparisons | 244402 |
| Small minimum-multiple checks | 65536 |
| Small-oracle additions | 3993154 |
| Exact LCM values above the u64 range | 21608 |
| Pairs with a zero operand | 890 |
| Both-zero pairs | 2 |
| Coprime pairs | 69597 |
| Maximum Euclidean-oracle remainder steps | 54 |

The actual 21208-byte executable contains every byte of the original 3811-byte
HIA text and 672-byte metadata unchanged. The saved-byte check located the same
whole object using both public symbols, verified absence of object relocations,
and checked the nonexecutable GNU stack. Its controller only read saved bytes;
it did not run the executable again.

The post-run inventory check verified all 115 prior files with complete hashes
and modes unchanged, including the original 49 qualification files and six
host tools plus two helper sources. The original observer preserves a 60-second
limit for each command and an internal 180-second alarm. This does not claim an
independent external supervisor, realtime disk quota or hermetic host SDK.

The complete records are in
[actual-compile](../validation/linux-lcm-source-8180/actual-compile/README.md),
[native-plan](../validation/linux-lcm-source-8180/native-plan/README.md), and
[actual-native](../validation/linux-lcm-source-8180/actual-native/README.md).
The original source-only ABI and documentation are retained in the actual-native
package. The raw native image is recoverable from its complete canonical
Base64 transport; its calculated binary Git identity is not presented as a
separately created or directly reread binary blob.

This qualifies the finite host fixture on x86-64 LP64. GNU C11 is required for
the reference fixture, including unsigned __int128 and the original GNU
omitted-middle conditional. The existing mathematical source proof and finite
native checks have separate scopes. Running the private GCD copy through LCM
does not retroactively create a standalone native qualification for the older
GCD component. Kernel runtime integration, ILP32, other architectures and full
Linux acceptance remain unqualified. No target-kernel call semantics changed.
