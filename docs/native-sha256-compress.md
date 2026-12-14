# Native SHA-256 compression

## Contract and acceptance boundary

The ordinary HIA export `native_sha256_compress(message:readbuf, state:mutbuf, workspace:mutbuf) -> u64` performs exactly one SHA-256 compression operation. Its three views occupy six System V AMD64 argument words. The production implementation is `src/sha256_compress.hepta`; its source hash, roots, effects and public return values are bound by `compatibility/sha256-compress-abi.json`.

| Root | Exact length | Representation | Successful behavior |
| --- | ---: | --- | --- |
| Message | 64 bytes | Sixteen big-endian 32-bit words | Read only; every byte remains unchanged |
| Chaining state | 32 bytes | Eight little-endian 32-bit words | Feed-forward of the 64-round result into the supplied arbitrary state |
| Workspace | 256 bytes | Sixty-four little-endian 32-bit schedule words | Every byte is defined on success and retained on return |

A valid call returns zero. Any length mismatch returns the unsigned 64-bit encoding of `-22` before any payload read or write. The actual view allocations must be physically disjoint; the ABI does not turn invalid or overlapping physical pointers into valid inputs. Shape refusal precedes payload access even when an invalid length carries high 32 bits.

The component uses the SHA-256 functions, constants and compression recurrence in [NIST FIPS PUB 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), sections 4.1.2, 4.2.2 and 6.2.2. The host fixture also uses the initial state and padding definitions in sections 5.3.3 and 5.1.1.

The export accepts an arbitrary chaining state. It does not install the standard IV, add message padding, encode a final digest, implement a streaming ownership API, clear its workspace, or register a Linux Crypto API implementation. The host performs padding and digest encoding to test repeated calls to the actual native export. These tests make no FIPS certification or constant-time claim, execute no privileged instruction or guest, and leave full Linux acceptance at `HOLD`.

## Production algorithm review

The initial loop reads exactly sixteen words at message offsets 0 through 60, using a big-endian byte assembly, and writes the first sixteen workspace words in little-endian form. The schedule loop starts at index 16 and defines indices through 63. Its largest byte access is workspace byte 255. Each new word combines the index-minus-16 and index-minus-7 words with the two standard small-sigma functions.

The round loop runs from index 0 through 63. Its working state update carries the old words to the correct next positions, then feed-forward adds the original eight state words independently. State word offsets range from 0 through 28, so the final byte access is state byte 31. Arithmetic uses explicit 32-bit masks; the widest pre-mask sum contains five unsigned 32-bit terms and fits in a 64-bit HIA word.

There are twelve HIA functions: one public export and eleven private helpers for endian conversion, rotations, sigma functions, Boolean functions and indexed round constants. The private constant dispatcher is reached only with indices 0 through 63. Its final value is the index-63 constant. Source review independently regenerated all 64 constants with integer arithmetic and checked the block edge arities, local SSA references, types and declared call effects. Such source review does not provide native execution credit.

## Reproducible native build

Run the builder with already reproduced released compiler directories:

```sh
python3 -I -S -B tests/sha256_compress_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/sha256-compress-native

python3 -I -S -B tests/test_sha256_compress.py \
  --native-report build/sha256-compress-native/report.json \
  --output build/sha256-compress-host
```

The builder requires assertions and refuses optimized Python execution. It validates the unchanged Core compiler identity and the released ordinary disjoint compiler qualification. It snapshots the static local Python import closure, production source, ABI, compiler inputs, native gate inputs and stack-checker inputs.

The source is compiled twice with empty `PATH`. Both successful compiler outputs must be byte-identical and their raw output is retained. The ordinary native gate must admit exactly one object, one ABI record and zero external relocations at its unchanged capacity of 24. No provider or imported terminal is included.

The linked library is bound to the entire original object `.text`. Every text byte is compared after linking, including private helpers. The absence of external imports and relocations does not imply an absence of internal machine-code calls: those private calls are part of the unchanged object text. The host additionally rereads the complete loaded library text before and after its campaign.

An independent decoder and the existing stack analyzer measure the public export and every reachable private callee. The report retains the decoder, checker, policy, critical call chain and measured bytes. The existing policy uses the export measurement plus one external call return, a capacity multiple of three, and 4,096 reserve bytes against 65,536 configured bytes. Neither the policy nor its capacity is relaxed. This is a standalone export measurement; no kernel call-site integration or full runtime stack proof is inferred from it.

The native report has schema `heptakernel.sha256-compress-native.v1` and status `COMPILED` only after verification. That status alone is not a host test pass.

## Independent scalar oracle

The Python oracle does not import the HIA helpers or copy the production table of 64 round constants.

It enumerates the first 64 prime numbers using integer trial division. For each prime `p`, it obtains the corresponding round constant as `floor(cuberoot(p << 96)) & 0xffffffff`. The cube root is found by integer bisection and checked between consecutive cubes. The first eight state words are derived with `math.isqrt(p << 64) & 0xffffffff`. No floating-point approximation is used.

The oracle parses the message with a big-endian unpack, creates a fresh Python list of all 64 schedule words, computes the scalar recurrence, and returns the complete little-endian state and schedule. It compares those outputs with the native caller rather than deriving expectations from production functions.

For complete messages, the host constructs full padding, starts from the independently derived IV, and passes each actual returned native state to the next actual native invocation. It compares the final big-endian digest against `hashlib.sha256`. The inventory also records the complete message and padded bytes, so the saved trace can independently reconstruct every chaining edge.

## Required native campaign inventory

These are the required cases encoded by the harness. They become observed execution counts only when the emitted host report has `status: PASS` and its complete source, tool, object, library and trace verification succeeds.

| Category | Original native calls | Description |
| --- | ---: | --- |
| Fixed arbitrary-state matrix | 64 | Four states × four blocks × four initial workspace patterns |
| Seeded arbitrary states and blocks | 128 | Independent seed-derived message, state and workspace roots |
| Repeated compression of returned roots | 16 | A prior actual state and schedule are supplied to a subsequent call |
| Complete-message compression blocks | 166 | Twenty-six padded messages, each compared to hashlib |
| Guarded malformed shapes | 15 | Five wrong lengths for each of the three roots |
| Inaccessible-page malformed shapes | 15 | The same fifteen shapes with every payload on an inaccessible page |
| **All original caller invocations** | **404** | Includes 374 successful compressions and 30 shape refusals |
| Separately compiled normal-return controls | 28 | Test-sensitivity checks; never counted as original caller calls |
| **All native calls in the campaign** | **432** | Original calls plus compiled controls |

There are 389 guarded original calls and 28 guarded compiled-control calls. Every guarded invocation saves and compares all 352 root bytes and all 192 guard bytes. Each root has 32-byte leading and trailing guards, and the harness proves that all three complete guarded allocations are disjoint. The read-only message root remains unchanged even in the compiled-control campaign.

The fixed arbitrary-state matrix includes all-zero, all-one, standard-IV and ascending-byte states. Blocks and initial schedules use zero, all-one, ascending-byte and seed-derived patterns. The 128 additional arbitrary-state cases do not assume the standard IV.

The complete-message inventory contains the empty message, `abc`, the standard 56-byte example, ascending-byte messages of lengths 55, 56, 63, 64, 65, 119, 120, 127, 128 and 129, a 1,024-byte multi-block message, and twelve seed-derived messages of lengths 1, 7, 31, 54, 57, 66, 255, 256, 257, 1,023, 1,024 and 4,096. This yields 26 digests and 166 real compression calls. Padding boundary cases exercise both the one-block and two-block finalization forms.

For each root of exact size `n`, the malformed shape set supplies lengths zero, `n-1`, `n+1`, `2^32+n` and `2^64-1`. The original guarded caller must preserve every root and guard, and the child campaign must return `-22` without accessing any of its three inaccessible payload pages. A child signal, timeout or nonzero exit is a test failure.

## Compiled normal-return controls

The 28 control sources are compiled twice with the same released disjoint compiler. Each change is anchored to exactly one production source location or one named private function, and each compiled object must preserve the public ABI. These altered objects are linked separately; they receive no ordinary-gate or production-runtime acceptance credit.

The control inventory covers:

- Accepting each root at an incorrect size and truncating each root length to 32 bits.
- Incorrect success or shape-refusal status.
- Incorrect message-read, state-read and state/schedule-write endian handling.
- A wrong rotation or shift in each of the four sigma functions.
- Incorrect choice and majority Boolean functions.
- Changed first and last round constants.
- A wrong schedule predecessor, a missing final schedule word and omitted extended schedule writes.
- A missing final round and an incorrect round-state permutation.
- XOR in place of feed-forward addition and an omitted final state word.
- Loss of the high bit during round arithmetic.
- A workspace write before shape refusal.

Controls use a fixed nontrivial 64-byte block, a fixed arbitrary state containing high and low bits, and an all-one workspace. All roots still have their complete original physical capacity. Incorrect accepted lengths are larger than the actual root size, while all retained algorithm accesses stay within the actual original allocation. This keeps the controls bounded and permits normal return. Compiler rejection, a signal, a bounds trap, a changed guard or an unchanged result is a campaign failure; none is credited as a detected normal-return control.

Before compiling each control, the harness prints its name and index so a failed compiler receipt identifies the exact case. The original source, every changed source, both compiler outputs, resulting objects and linked libraries are retained.

## Evidence and independent replay

The host saves a fresh 32-byte seed, the complete case inventory, complete message and padded bytes, message digests, before/after guarded roots for every guarded call, and separate before-call/returned journals. The protected child retains its complete stdout, shape results and attempts.

The independent trace pass regenerates the exact inventory from the saved seed, checks the exact call order and complete coverage, compares every saved root and guard to the independent scalar prediction, validates actual previous-state links, and recomputes all 26 complete-message digests. It also rereads the attempted-call journal against the trace. This pass adds zero native or guest calls.

After the campaign, verification rereads original source inputs, saved input copies, the released compiler qualification, the native ordinary-gate receipts, all generated objects, each control's exact changed source, both compiler outputs, every linked library, loaded text, Python/backend and linker identities, command outputs, seed, inventory and digest files. The host report does not turn designed inventory counts into success by merely writing a summary.

The report schema is `heptakernel.sha256-compress-host.v1`. Its primary counters are `actual_compression_calls=404`, `compiled_normal_return_controls=28` and `total_native_calls=432` when this exact inventory passes. It also records `guest_executions=0`, `runtime_qualified=false`, `kernel_integration_qualified=false` and `full_linux_acceptance=HOLD`. Claims about Linux crypto interfaces, live-kernel use, privileged execution, FIPS validation, side-channel resistance or complete HIA Linux replacement require separate evidence.

## Observed qualification receipt

The original compression campaign at commit `6269aa2dd635d5a525b1f58d4f91dac57c6dcb44` passed [run 49215771467](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49215771467) on 2026-12-14 UTC. The emitted receipt records **404 original caller invocations, 28 separately compiled normal-return controls, 432 total native invocations, and 26 complete-message hashlib comparisons**. The standalone required stack was 29,152 bytes against the unchanged 65,536-byte capacity. See the [retained raw log, receipt and artifact identity](../validation/sha256-compress-20261213/README.md) for exact hashes and scope. This is host compression qualification; `runtime_qualified=false`, `guest_executions=0` and `full_linux_acceptance=HOLD` remain unchanged.
