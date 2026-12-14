# Native one-shot SHA-256 digest

## Contract

The ordinary HIA export `native_sha256_digest(message:readbuf, digest:mutbuf, scratch:mutbuf) -> u64` computes a complete SHA-256 digest. HIA owns IV installation, block staging, padding, the u64 bit-length field and final digest publication. The complete unchanged `native_sha256_compress` object performs compression.

| Root | Required extent | Access and representation |
| --- | --- | --- |
| Message | Any byte length below 2^61 | Read only; unchanged on every return |
| Digest | Exactly 32 bytes | Eight big-endian u32 words, published after all compressions succeed |
| Scratch | Exactly 352 bytes | Block [0,64), little-endian state [64,96), little-endian schedule [96,352) |

The three views occupy six System V AMD64 argument words. Actual storage must be physically disjoint. Wrong mutable-root sizes and message lengths of at least 2^61 return unsigned u64 `-22` before any payload read or write. Success returns zero.

Every nonzero provider result is propagated as the complete u64 value, with no later compression call and no digest change. Scratch retains IV initialization, the current staged block and any provider state/schedule writes, including writes made before refusal. There is no rollback or clearing on that path. On success it retains the last padded block, final state and complete final schedule.

Final publication consists of byte writes after all provider calls succeed. Atomic multiword publication to concurrent observers is not claimed.

The source and ABI are `src/sha256_digest.hepta` and `compatibility/sha256-digest-abi.json`. Padding, IV and compression follow [NIST FIPS PUB 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf), sections 5.1.1, 5.3.3 and 6.2.2. Linux Crypto API registration, streaming contexts, FIPS validation, constant-time qualification and live-kernel integration require separate evidence.

## HIA implementation and borrow rules

Entry inspects only lengths. The message bound ensures that multiplication by eight fits the encoded u64 bit length. IV initialization follows admission.

The caller copies each full 64-byte message block into scratch, invokes compression and checks its complete status. The loop maintains `offset <= message_bytes`; an advance occurs only when at least 64 bytes remain.

For the final zero through 63 bytes, HIA clears the full block, copies the tail and appends `0x80`. Remainders below 56 use one final block. Remainders 56 through 63 first compress that padded block, then clear a second block. The last eight bytes hold the big-endian bit length. Digest publication reverses the byte order within each final little-endian state word.

One private helper creates a read-only block view at offset 0/length 64, a mutable state view at offset 64/length 32 and a mutable schedule view at offset 96/length 256. All offsets and lengths are literal usize values recognized by the existing disjoint compiler. The three derived loans stay in one basic block and end in reverse order before return. No derived view crosses a block edge or escapes a function; the parent scratch is unused while the HIA loans are active.

The source contains eight functions, 35 blocks and 181 instructions. Every public and private function fits the existing six-word argument ceiling. The caller does not introduce a compiler profile, increase any instruction or native-gate ceiling, or add a privileged operation.

## Build and native custody

Reproduce the unchanged released compiler profiles, then run:

```sh
python3 -I -S -B tests/sha256_digest_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/sha256-digest-native

python3 -I -S -B tests/test_sha256_digest.py \
  --native-report build/sha256-digest-native/report.json \
  --output build/sha256-digest-host
```

The builder requires assertions and compiles the complete caller and original provider twice each with empty `PATH`. Each pair must be byte-identical. Ordinary admission requires two objects, three ABI records and one external relocation at the unchanged capacity of 24.

The provider source remains pinned to SHA256 `8a66298c99a8e9293c98e15997b8776af773a26dc7b2ffa4edb9794bc02fc929`, with its original ABI verification. Sealed objects are passed to the linker. Verification reconstructs the caller's one permitted PC-relative relocation and compares both objects' whole loaded text intervals. The complete provider text, including its private helpers, remains unchanged.

Stack analysis covers the complete original two-object call graph: caller, caller helpers, compressor and compressor helpers. The existing threefold capacity margin plus 4,096-byte reserve is checked against 65,536 bytes. Decoder, checker, policy, critical chain and measured bytes are retained. This standalone measurement does not qualify an eventual kernel call site.

The native report schema is `heptakernel.sha256-digest-native.v1`. Its `COMPILED` status is distinct from host qualification.

## Independent original-provider oracle

The host reuses the independent scalar model in `tests/test_sha256_compress.py`. It derives round constants using exact integer cube roots of primes and the IV using exact integer square roots. It neither calls production HIA helpers nor copies the production table of 64 constants.

The one-shot model constructs the complete padded message, starts from the derived IV, applies the scalar recurrence and predicts all scratch bytes. The host compares the actual digest to `hashlib.sha256` and independently checks the final padded block, little-endian state and all 256 schedule bytes. A digest match alone is insufficient.

Original-provider cases cover every message length from zero through 130, exercising every padding remainder across block boundaries. They include `abc`, the standard 56-byte example, a fixed multi-block message and seed-derived messages through 4,096 bytes. Zero, all-one and ascending-byte mutable roots test initialization independently of previous contents. Eight cases feed actual returned digest/scratch roots into another invocation and must restart from the IV.

The largest physically executed message in this inventory is 4,096 bytes. Messages near the mathematical ABI limit are not described as executed.

## Controlled import observations

A separate library links the same original HIA caller object to `tests/fixtures/sha256_compress_double.c`. It receives no ordinary-gate acceptance credit. The original two-object library supplies real SHA-256 results.

The C fixture performs bounded arithmetic instrumentation. At each call it records all six argument words and the complete outer message, digest and scratch. It checks exact imported pointers and lengths before accessing a view. It then transforms state and schedule using an independently modeled byte rule, records complete outer roots again and returns a configured u64 status.

The resulting observations verify exact transport, every staged padded block, IV installation, returned-state chaining, preservation of the preceding schedule until the provider changes it, and the old digest at every import. They also verify complete status propagation, stopping at the first refusal and retention of provider scratch writes even when the result is nonzero.

The refusal campaign injects 12 nonzero statuses at every compression position for twelve message lengths. Statuses include the u32 boundaries, high 32 bits, the high u64 bit, unsigned `-22` and `2^64-1`. Four actual failed calls are retried with their returned scratch and must reinstall the IV.

The fixture is compiled twice to identical objects. Its source, compiler, commands, raw outputs and objects are retained. Caller and C objects are sealed during linking, unresolved symbols are forbidden, and the loaded library's whole text is reread. The observer permits at most 128 events and 4,096 outer message bytes; overflow fails the harness.

## Required inventory and counts

These are required inventory counts. They become observed qualification results only when the host emits `status: PASS` after completing every check.

| Campaign | Unmodified HIA caller invocations |
| --- | ---: |
| Real-provider successes, including eight returned-root replays | 180 |
| Real-provider guarded malformed inputs | 13 |
| Real-provider inaccessible-page refusals | 13 |
| **Original-provider graph** | **206** |
| Controlled-provider successes and retries | 24 |
| Controlled-provider refusals | 372 |
| Controlled-provider guarded malformed inputs | 13 |
| Controlled-provider inaccessible-page refusals | 13 |
| **Controlled-provider graph** | **422** |
| **Unmodified caller total** | **628** |
| Separately compiled normal-return controls | 36 |
| **All native caller invocations** | **664** |

The 396 controlled non-shape cases produce 919 directly observed imports. Compiled-control imports are reported separately. Compression counts for the real provider are expected counts derived from the bound caller control flow; the original compression object is not instrumented and those counts are not labeled as direct observer measurements.

There are 13 malformed cases: zero, one short, one long, `2^32 + exact_size` and `2^64-1` for each mutable root, plus message lengths `2^61`, `2^61+1` and `2^64-1`. Both libraries execute them on guarded allocations and in a child with every payload page inaccessible. The controlled child also requires zero imports. Signals, timeouts or unexpected calls fail qualification.

All 602 guarded original-caller calls and all 36 controls retain and compare the entire physical message, 32 digest bytes, 352 scratch bytes and 192 guard bytes. Empty-message cases retain guards. The harness proves disjointness of complete guarded allocations. Import events retain complete call-time roots separately from final caller outputs.

## Normal-return controls

All 36 changed sources are compiled twice with the same released disjoint compiler, preserve the public ABI and link separately to the C observer. Their one external relocation remains bound. The original compression object is never altered.

Controls cover wrong accepted sizes, truncated shape lengths, an incorrect message bound, wrong return codes, IV corruption/omission, the padding marker, both 55/56-byte boundary errors, omitted first/last clearing, nonzero padding, the length multiplier, length byte order/offset, short/full block copying, ignored offsets and skipped message blocks.

Other controls exercise refusal handling in all three compression stages, truncated and remapped statuses, premature digest publication, an unauthorized early schedule write, scratch modification after return, digest byte order/state offset, omitted digest bytes, malformed provider subviews and a write before shape refusal.

Altered accepted lengths retain sufficient real storage for every algorithm access. A displaced state subview uses offset 65 and length 31, keeping it physically bounded and disjoint while violating the provider contract. The skipped-block control uses a 128-byte message so its altered loop remains bounded. Clearing controls use a 56-byte message, making the relevant byte visible in an overflow-padding observation.

A control is credited only after a normal native return, intact guards and a difference in the complete result/roots or exact import observations. Compiler refusal, a bounds trap, a signal or observer overflow is a harness failure. Control name/index is printed before compilation.

## Saved evidence and independent replay

The host retains the seed, exact inventory, complete before/after guarded roots, every controlled-provider entry/exit snapshot, raw arguments, results and before-call/returned journals. It saves all 180 real digest comparisons and each protected child's raw output.

Independent replay regenerates the inventory from the seed, checks exact call order and coverage, reconstructs every result, validates all twelve actual returned-root replays and every call-time observation, compares full roots/guards and rereads the journals. It adds zero native calls.

Source custody includes caller source/ABI, unchanged compression source/ABI, both scalar/host models, the C fixture, local Python import dependencies, compiler inputs, gate inputs and stack-checker inputs. Final verification rereads those originals and saved copies, compiler qualifications and outputs, objects, sealed-link identities, linked/loaded text, tool and command outputs, seed, inventory, digests and protected-child evidence.

File-backed Python modules are bound to their files and import specifications. Modules without files must be explicitly identified as built-in by both the module registry and import specification; their binding records the interpreter identity. Math and hashlib-backend bindings are reread after execution.

The host schema is `heptakernel.sha256-digest-host.v1`, with required primary counters `actual_digest_calls=628`, `compiled_normal_return_controls=36` and `total_native_caller_calls=664`. Reports retain `runtime_qualified=false`, `guest_executions=0` and `full_linux_acceptance=HOLD`; the host also records `kernel_integration_qualified=false`. Neither cryptographic certification nor complete Linux replacement is inferred from this component.

## Observed host component qualification: 2026-12-14

The isolated workflow at commit `352df88559d0770b0de112276ca815c4ab6c51a0` passed [run 49218565978](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218565978), [job 151414635126](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218565978/job/151414635126), on 2026-12-14 UTC. The [retained evidence directory](../validation/sha256-digest-20261214/README.md) contains the original complete log, exact CI receipt, API metadata and artifact identity.

The observed result is **628 original caller invocations plus 36 compiled normal-return controls, totaling 664 native caller invocations**. Original-provider and controlled-provider graphs account for 206 and 422 original caller invocations respectively. The run observed 919 C imports from the original caller, 180 complete-message hashlib matches and twelve actual returned-root replays. Its independent saved-trace readback passed with 317,879 root bytes and 115,584 guard bytes compared; replay added no native calls.

The original closed graph contains two native objects, three ABI records and one external rel32 relocation at unchanged native-gate capacity 24. The caller text has 10,081 bytes and the unchanged compression-provider text has 20,942 bytes. The complete standalone graph requires 37,216 stack bytes under the unchanged three-times-bound plus 4,096-byte reserve policy, within 65,536 configured bytes.

Artifact `16721349750` contains 16,886,357 bytes and has ZIP SHA-256 `da51a1ccfcfd306c65e966d9be7d0ac055195eca26e2496d311921a86f20ce7a`. The retained complete CI receipt is 15,888 bytes with SHA-256 `f83b3395dc4f1c50962d35268557dd1a2b7d05ecad00147afebd6e589b949884`, exactly matching the identity printed by CI.

This PASS covers the native one-shot digest host component with HIA-owned padding and the unchanged provider. It does not qualify a streaming API or kernel integration. `runtime_qualified=false`, `kernel_integration_qualified=false`, `guest_executions=0`, `full_linux_acceptance=HOLD`, `security_certification_claimed=false` and `constant_time_verified=false` remain unchanged. This evidence update introduces or executes no new tests.
