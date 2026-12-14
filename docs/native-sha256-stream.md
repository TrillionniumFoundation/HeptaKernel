# Native HIA streaming SHA-256

## Contract

[The HIA source](../src/sha256_stream.hepta) exports three ordinary functions
and links the complete unchanged [compression provider](../src/sha256_compress.hepta)
through the released disjoint borrowed-view compiler.

| Export | Typed parameters | Result |
| --- | --- | --- |
| native_sha256_stream_init | context: mutbuf | u64 |
| native_sha256_stream_update | message: readbuf, context: mutbuf | u64 |
| native_sha256_stream_final | digest: mutbuf, context: mutbuf | u64 |

Each context is exactly 384 bytes; final output is exactly 32 bytes. Public
interfaces require at most four register words. Roots must be valid for their
declared lengths, physically disjoint and exclusively owned during the call.
The [ABI record](../compatibility/sha256-stream-abi.json) freezes the exact source,
layout, error precedence and failure behavior.

| Context offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 64 | Pending message or current compression block |
| 64 | 32 | Eight little-endian chaining words |
| 96 | 256 | Last complete little-endian compression schedule |
| 352 | 8 | Cumulative accepted message bytes |
| 360 | 8 | Pending message bytes |
| 368 | 8 | Version marker HSH256S1 |
| 376 | 8 | ACTIVE = 1, FINALIZED = 2, FAILED = 3 |

Metadata words use little-endian u64 encoding. An active context requires the
expected marker, phase 1, total below 2^61, and pending count equal to total
modulo 64. These structural checks do not authenticate caller-owned state.

Initialization clears all context bytes and installs the SHA-256 IV. It resets
active, finalized and failed contexts. Update accepts arbitrary chunk boundaries
and retains a partial block. Empty update is an exact no-op on a valid context
and does not access its message pointer.

The cumulative maximum is 2^61 - 1 bytes. Update checks remaining capacity before
message reads or context writes. Finalization adds the 0x80 marker, zero padding
and big-endian bit length specified by
[NIST FIPS 180-4, sections 5.1.1, 5.3.3 and 6.2.2](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).
After one or two padding compressions succeed, it publishes the eight big-endian
digest words and sets FINALIZED. Update and final refuse that state until init.

## Refusal and publication

| Condition | Complete u64 result | Observable writes |
| --- | --- | --- |
| Success | 0 | Operation-specific updates |
| Wrong outer shape or invalid active metadata | -22 encoded as u64 | None |
| Cumulative length overflow | -75 encoded as u64 | None |
| Compression returns nonzero | Exact provider result | Staged block/provider writes retained; phase FAILED |

Outer shape checks precede all root reads and writes. Metadata checks precede
message reads and context writes. Update and final mark the context FAILED before
their first mutation. A compression failure leaves pre-call byte counts, staged
block and provider writes, and subsequent operations refuse until init resets it.

The digest is written only after every required compression succeeds. This
publication-order contract does not establish atomic 32-byte visibility to
concurrent readers, rollback after a caller-induced memory fault, or concurrent
access to a shared context.

## Build and host observations

~~~sh
python3 -I -S -B tests/sha256_stream_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/sha256-stream-native

python3 -I -S -B tests/test_sha256_stream.py \
  --native-report build/sha256-stream-native/report.json \
  --output build/sha256-stream-host
~~~

Both objects compile twice under empty PATH. The unchanged capacity-24 native
gate admits their exact sealed bytes: two objects, five ABI records and one
external rel32 call site. Complete export wrappers, private bodies and provider
text are bound after relocation. Every public entry receives its own full call
graph stack analysis under the unchanged three-times-bound plus 4,096-byte reserve
policy and fixed 65,536-byte standalone allocation.

The host campaign compares complete context and schedule bytes with an independent
block-concatenation oracle using prime-derived SHA-256 constants. Complete messages
also compare with hashlib. Cases cover partitions, single-byte chunks, empty
updates, padding boundaries, reset/finalized states, high metadata bits, cumulative
overflow and inaccessible-root refusals. Synthetic near-limit states exercise
encoding and overflow; they do not represent an actually processed 2^61-byte message.

A test-only C provider records whole context and digest bytes at import boundaries.
It exercises early and late failures and full-width status propagation. Controlled
graphs receive no original-provider or production gate credit. Thirteen compiled
HIA caller variants must return normally and violate the expected contract.
Independent trace replay checks the seeded inventory, every context transition,
root guards and import observations.

[The focused workflow](../.github/workflows/native-hia-sha256-stream.yml) targets
main and codex/hia-sha256-stream-* branches. It reproduces pinned compiler locks,
runs the build/host campaigns, independently replays the saved observations and
requires actual PASS before writing a qualification receipt. Complete compilers,
objects, caller variants, observer source, root snapshots, journals and logs are
retained in the artifact.

## Local checkpoint on 2026-12-14

The source SHA-256 is
b951a261e77ae0c27fb5b88be24380e96626c51075a502ca4082fcdfa7c92630.
Before the execution environment disconnected, this source passed 1,754 preliminary
native calls across 207 message lengths and randomized partitions. Digests matched
hashlib and repeated final/update calls left finalized contexts unchanged.

The formal two-object native build also completed. Its caller text was 15,428 bytes;
the largest standalone policy stack requirement was 37,792 of 65,536 bytes.
The environment disconnected during the complete host campaign, and its completion
report and temporary build artifacts were not recovered. These preliminary
observations do not constitute retained full qualification. The HIA source was
reconstructed and its exact SHA-256 checked against the executed source before
the checkpoint was pushed.

The complete host result remains pending until a retained rerun or workflow
supplies the exact PASS report. No guest execution, Linux crypto API, runtime
integration, whole-image stack qualification, constant-time guarantee or
cryptographic certification is claimed. Full Linux acceptance remains HOLD.
