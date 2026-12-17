# Native HIA streaming SHA-256

## Independent CI qualification on 2026-12-16

Source `8a266cc6fd787779afd759d733a3a27799f48e16` passed the complete
[CI run 49968912517](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49968912517).
Its original job completed all 19 steps successfully from
2026-12-16 22:36:42 to 22:38:29 America/New_York
(2026-12-17 03:36:42 to 03:38:29 UTC), including native compiler reproduction,
the host campaign, independent saved-observation replay and artifact upload.

| This CI campaign | Count |
| --- | ---: |
| Original graph guarded public entries | 4,378 |
| Original graph protected-root public entries | 26 |
| Controlled graph public entries | 885 |
| Compiled caller-control public entries | 13 |
| Total public entries | 5,302 |
| Complete message comparisons with hashlib | 505 |
| Controlled-provider import observations | 438 |

The original graph retains two objects, five ABI records and one external
relocation under the capacity-24 gate. Complete root and guard comparisons cover
2,117,216 and 630,464 bytes respectively. The maximum standalone stack requirement
remains 37,792 of 65,536 bytes under the original three-times-bound plus 4,096-byte
reserve policy. Replay adds no execution counts; controlled-provider observations
do not count as original-provider calls.

[The retained original CI evidence](../validation/sha256-stream-ci-20261216/README.md)
contains the complete job log, exact recovered 5,874-byte final receipt, original
workflow and API records. The recovered receipt matches the original report's
printed SHA-256. The artifact API and upload log identify the original
16,566,041-byte ZIP and its digest. The operator transport disconnected before
independent whole-archive readback completed, so per-member ZIP verification and
a second local replay remain pending. The unavailable earlier local archive
is not used as evidence for this run.

These CI counts are independent of the historical local observations below.
The passed qualification covers ordinary native component execution at the
named source; guest execution, Linux crypto API integration and whole-image
runtime qualification remain open.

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
requires actual PASS before writing a qualification receipt. Its always-upload
step requests an artifact containing complete compilers, objects, caller variants,
observer source, root snapshots, journals and logs. A pushed commit or queued job
does not establish execution or a PASS result.

Protected-root observations are also replayed against a fixed ordered 26-call
inventory and 52 start/return journal entries. Each accessible context retains
complete before/after bytes and guards. The child records its protected mapping
permissions, then checks the entire mapping after restoring access. At campaign
completion and during CI readback, the verifier rechecks both controlled-provider
objects, all 14 controlled libraries, all 13 compiled caller variants and both
compiler outputs for each variant.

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

### Later r3 PASS observation and evidence loss

After recovery, a complete campaign named sha256-stream-host-r3 reported PASS.
The completed live report was inspected before the second executor reset. Its
observed counts were:

| r3 observation | Count |
| --- | ---: |
| Original graph guarded public entry calls | 4,370 |
| Controlled graph public entry calls | 885 |
| Compiled caller control calls | 13 |
| Original graph protected-root calls | 26 |
| Total public entry calls, derived from those four rows | 5,294 |
| Complete message digest comparisons with hashlib | 505 |
| Controlled provider import observations | 438 |
| Shape/metadata refusals without compression | 1,260 |
| Length overflow refusals without compression | 8 |
| Propagated nonzero provider results | 165 |

These are r3 counts only. The preliminary 1,754 calls and the earlier r2 campaign
are excluded. Import observations and refusal categories are already represented
within the recorded campaign; they add no public entry calls. The host reported
its internal saved-trace replay PASS. This observation does not claim an additional
independent r3 replay by the receipt author.

The second executor reset removed the temporary build tree before the original
r3 report, traces, seed, inventories and object bundle were preserved durably.
The original report hash and the exact tested whole-checkout commit are unknown.
The implementation checkpoint is
[b7fb243284c7fa2c199f601b4e8ceb9ff391f9f4](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b7fb243284c7fa2c199f601b4e8ceb9ff391f9f4);
it does not bind the entire lost test environment.

The [observation receipt](../validation/sha256-stream-observed-20261214/observation.json)
preserves these explicitly limited facts. It reconstructs a report observation
and supplies no original execution evidence. Its status is
OBSERVED_ONLY_RAW_EVIDENCE_UNAVAILABLE; that historical checkpoint did not
establish retained host qualification.

The protected-call and controlled-graph custody hardening in
[4c16c9de2c63812ec871802cc50c7f68db51cdce](https://github.com/TrillionniumFoundation/HeptaKernel/commit/4c16c9de2c63812ec871802cc50c7f68db51cdce)
postdates r3 and does not inherit its PASS result. The independent CI campaign
above supplies a separately retained result for the later source, with its
own reports, source snapshots, seed, inventories, traces, journals, observer
evidence, objects and compiler provenance in the original Actions artifact.
It does not recover the lost r3 evidence.

No guest execution, Linux crypto API, runtime integration, whole-image stack
qualification, constant-time guarantee or cryptographic certification is claimed.
Full Linux acceptance remains HOLD.
