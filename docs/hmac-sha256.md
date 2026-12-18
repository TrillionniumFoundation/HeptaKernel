# Native HIA HMAC-SHA256

`src/hmac_sha256.hepta` adds one ordinary HIA owner for the complete 32-byte
HMAC-SHA256 result. It calls the existing streaming SHA-256 exports and retains
both the streaming and compression sources unchanged. The construction follows
[RFC 2104, section 2](https://www.rfc-editor.org/rfc/rfc2104.txt); the external
known-answer cases come from
[RFC 4231, sections 4.2–4.8](https://www.rfc-editor.org/rfc/rfc4231.txt).

## Public contract

```text
native_hmac_sha256(key: readbuf, message: readbuf, workspace: mutbuf) -> u64
```

The three views occupy six ABI register words. The caller owns valid, physically
disjoint roots and serializes access to the workspace. The workspace is exactly
608 bytes, with the following regions:

| Offset | Bytes | Role |
| --- | ---: | --- |
| 0 | 32 | Published tag |
| 32 | 384 | Original streaming SHA-256 context |
| 416 | 64 | Normalized key block |
| 480 | 64 | Inner or outer pad |
| 544 | 32 | Inner digest |
| 576 | 32 | Staged final tag |

Keys up to 64 bytes are zero-padded; longer keys first pass through the original
SHA-256 stream. The owner computes the inner hash with pad byte `0x36`, then the
outer hash with pad byte `0x5c`. Every provider call checks its complete 64-bit
status before continuing. The native sources, exact ABI, provider identities,
limits and error precedence are frozen in
`compatibility/hmac-sha256-abi.json`.

The maximum declared key length is `2^61 - 1`; the maximum message length is
`2^61 - 65`, leaving 64 bytes for the inner pad within the streaming provider's
SHA-256 length bound. The implementation does not narrow either length. These
limits describe the accepted contract, not an observation of physically hashing
messages near those limits.

## Publication and cleanup

| Outcome | Result | Workspace effect |
| --- | --- | --- |
| Wrong workspace size | Full u64 representation of `-22` | No reads, writes or imports |
| Either declared input length exceeds its limit | Full u64 representation of `-75` | No reads, writes or imports |
| A provider returns nonzero | Original full-width provider status | Published tag preserved; all 576 scratch bytes cleared |
| All providers return zero | `0` | Complete 32-byte tag published; all 576 scratch bytes cleared |

Shape admission precedes length admission. Every accepted computation first
clears scratch, so previous tags or partially completed scratch cannot affect a
new operation. The final digest stays in its private staging region until every
provider succeeds. All accepted-call exits clear the stream context, normalized
key, pads and staged digests. Key and message bytes remain unchanged.

Cleanup is an observable property of the caller-owned workspace on normal
return. This component does not establish erasure of temporary compiler stack
slots or CPU registers, recovery after a trap, constant-time execution, atomic
publication to concurrent readers or a cryptographic security certification.
It provides the full tag; comparison, truncation policy and key management are
separate caller responsibilities.

## Native graph and stack

The builder compiles each source twice under an empty `PATH`. The unchanged
capacity-24 ordinary native gate admits three objects, nine ABI records and
eight external call relocations. Seven call sites belong to the HMAC owner;
the eighth remains the original stream-to-compression call. The graph preserves
the complete original provider bodies. The linker consumes sealed object
snapshots, and complete original text is compared after relocation.

The standalone stack checker includes the complete HMAC, stream and compression
call graph with the existing three-times-bound plus 4,096-byte reserve policy.
The initial local build emitted 9,958 bytes of HMAC text and required 47,536 of
65,536 stack bytes. A fresh build receipt remains authoritative for its exact
source and compiler identities.

## Host campaign

The host suite performs 304 original-graph calls:

- Seven RFC 4231 cases. Case 5 contributes its specified 16-byte prefix;
  Python `hmac` independently checks all 32 output bytes in that case as well.
- 238 key/message boundary combinations, including key lengths 63, 64 and 65
  and SHA-256 padding boundaries 55, 56, 63 and 64.
- 32 retained-seed differential cases, one 65,536-byte message with a
  1,025-byte key, and 16 sequential calls reusing the same workspace allocation.
- Seven workspace-size refusals and three oversized declared-length refusals.

The invalid length cases pass small real backing buffers and impossible length
metadata solely to check refusal before access. They do not allocate or process
the enormous declared payloads. All successful operations use complete real
backing allocations. There are no deliberately inaccessible mappings, intended
faults or privileged host operations in this campaign.

Each call compares every key, message and workspace byte and six adjacent
32-byte guards. Successful original calls compare their full tags with Python's
`hmac` implementation and check every scratch byte is zero. The 16 sequential
calls use actual returned workspace bytes; their 15 reuse transitions retain
the same address.

A separate 69-call controlled graph links the original HMAC object to a small
ordinary C data fixture. It supplies known mutations and captures all 608
workspace bytes before and after each import. It runs two complete sequences,
then returns nonzero at all eight short-key and eleven long-key import positions,
using three full-width statuses per position. The 57 failure returns check early
stop, original-status propagation, delayed tag publication and complete scratch
cleanup even when the provider wrote before returning an error. The same ten
outer refusals observe zero provider calls. These data fixtures receive no
original-provider or production-gate execution credit.

The suite retains its seed, complete ordered inventory, start/return journal,
guarded roots and provider snapshots. Independent replay derives all 373
public entries, 294 original HMAC comparisons, seven RFC cases, 325 controlled
import observations, 57 provider failures, 14 shape refusals, six length
refusals, 15 workspace reuse transitions and 203,328 scratch bytes cleared.
Replay adds no native executions. Its input checks cover the complete source
and tool identities, native receipt, controlled object/library identities and
saved observations.

## Build and execute

```sh
python3 -B tests/hmac_sha256_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/hmac-sha256-native

python3 -B tests/test_hmac_sha256.py \
  --native-report build/hmac-sha256-native/report.json \
  --output build/hmac-sha256-host

python3 -B tests/test_hmac_sha256.py --replay build/hmac-sha256-host
```

Each output directory must be fresh. A completed receipt records the actual
observed counts and source hashes. This is an ordinary native component;
integration with the Linux crypto API, kernel users, whole-image stack and
runtime qualification remain open. Full Linux acceptance stays `HOLD`.
