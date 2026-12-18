# Dispatch witness 297: HIA source and independent byte model

This increment adds a typed HIA consumer for a supplied dispatch witness capsule. It preserves the raw dispatcher return, raw end-of-interrupt return, derived terminal status, and outer decision before projecting a receipt for the existing accounting state machine.

**Source review and independent byte-model validation passed. New compilation and native execution are separate tasks. Full Linux acceptance is HOLD; `full_rewrite_complete=false`.**

## Production changes

- `src/task_accounting_dispatch_witness.hepta`: 22 functions, 65 blocks, one fixed 294 receipt observer import, and one exported `native_task_accounting_dispatch_witness_observe`.
- `tools/author_task_accounting_dispatch_witness.py`: deterministic source/ABI author.
- `compatibility/task-accounting-dispatch-witness-abi.json`: six-machine-word ABI, capsule 256 B, public receipt 800 B, private work 2,328 B.
- `tests/task_accounting_dispatch_witness_oracle.py`: independently authored reference, revision 3.
- Contract, implementation documentation, and aggregate source freeze.

The implementation validates phase, numeric scheduler domain, retained public state, context, and membership before staging 112 private bytes and calling the fixed observer. Local refusals preserve all roots. After provider entry, the private projection may change even on refusal; the remaining 2,216 work bytes are unchanged. Public writes belong to the fixed provider.

The four phases distinguish armed data, dispatcher return, EOI return, and outer decision. Raw dispatcher values 0 and 64 are the accepted switch/stay paths. EOI data retains full u64 width. A recorded frame/failstop decision does not establish that a frame return or trap occurred.

The PREEMPT domain requires two distinct non-idle members, count 3..32, reason zero, count-checked shifts, exact ready bits, full-width owner generation, and separate STAY/SWITCH generation limits. Exact replay and one-way EOI enrichment follow the fixed provider. This wrapper does not capture/account, issue identity, read a clock, or reset an unsupported outcome.

## Executed source validation

The static campaign completed 680 checks. The deterministic author check passed and optimized Python invocations were rejected as expected. Independent review completed 1,695 passive assertions covering all functions/blocks, four loans and four ends, the provider call, fourteen staged words, refusal precedence, root extents, and ABI.

Author revision 2 corrected the portable contract path in ABI metadata; HIA bytes stayed identical. Original author/ABI revisions and actual tool results are retained.

## Actual independent byte model

Unique successful invocation: session 52091, launch 7217b2, terminal 0f47d3, exit 0, empty stderr.

| Observation | Actual value |
| --- | ---: |
| Attempts / returns / raw records / verified | 193 / 193 / 193 / 193 |
| Success / nonzero status | 58 / 135 |
| Fixed 294 observe byte-model calls | 72 |
| Synthetic provider reply cases | 2 |
| Shape cases, ordinary byte arrays only | 6 |
| Continuous histories | 6 histories, 42 records |
| Before/after entry source checks | 386 |
| Journal records | 772 |
| HIA/compiler/decoder/DSO/native/guest calls | 0 |

Expected bytes were frozen before the first transition. Histories continue actual previous public/work outputs without refreshing roots. Cases cover raw/EOI phases, exact replay, enrichment, regression/conflict, accounted replay, maximum ordinal/stamp numeric seeds, high-bit token mismatches, prior-owner boundaries, and refusal precedence. Numeric seeds do not establish real lifecycle history.

The internal elapsed time, measured before final report I/O, was 2.263619807003124 seconds. This is an execution observation, not a performance benchmark.

The full original report is 4,074,431 B, SHA256 `e896ec4e69fcb2ce9da10aa8f8438c145c54d4e0455ef93e4231cd025b00dccb`, Git blob `087b17edbdefd430c1c37513702b73745f21ca6f`. The complete attempt02 archive preserves that report, raw records, journal, saved inputs, stdout/stderr, and actual execution SDK originals: 19 members, 11,222,922 original bytes, individually indexed and read back.

Attempt01 exited 1 at the duplicate-label gate after one inventory materialization and before any transition/provider call. Two distinct outer-state values shared a label. Revision 3 adds the value to that one label and updates the driver pin/revision metadata. Transition/expected/provider logic is unchanged. The full failed attempt, prior sources, diffs, and tool originals remain preserved.

The ordinary native candidate set has 185 records, indices 0..142 and 151..192, excluding two synthetic replies and six shape cases. This publication does not claim native comparison.

## Evidence navigation

- `implementation/`: source archive, static report, five-file source-stage freeze, actual author/static results.
- `peer/`: complete independent contract/source reviews and review archive.
- `producer/`: audit of dispatcher/EOI return boundaries, retrieved source originals, and tree responses.
- `reference/`: complete successful/failed model archives, indices, original SDK records, revision diffs, final driver/preparation, handoff.
- `root/`: source reviews, both model launch reviews, exact label-delta review, and result review.
- `manifest.json`: exact identities of every other published payload.

Binary files are base64 with a final newline. Decode before comparing the binary identity; transport blobs have separate identities.

The aggregate freeze is a source-stage snapshot. Its PENDING fields remain historical; actual model completion is recorded here and in original reports. The old root reference review concerns revision 2. The separate attempt02 launch review and label-delta review bind revision 3.

## Remaining blockers

The privileged dispatcher already consumes six scalar words. Trusted event production still needs storage, identity/lifetime/epoch issuance, a valid clock interval, raw dispatcher/EOI return capture, and transport compatible with that ABI.

The standalone graph has a fixed 65,536-byte stack budget; existing IRQ/task stacks are 16,384 bytes. Safe IRQ integration, boot path, concurrency, unsupported-dispatch recovery, and actual EOI behavior remain open. New six-object compilation, fourteen-export stack analysis, and ordinary native comparison are separate work.

Coverage is unchanged: 17 gates (12 in progress, 5 not implemented, 0 verified), 347 families (3 in progress, 344 not implemented), and 422 syscall entries (39 in progress, 383 not implemented). wait4, getrusage, times, and waitid remain unimplemented. Whole-system workloads, upstream compatibility, drivers, architectures, concurrency, and full HIA closure remain open.

Parent candidate: `ac3e128d9a51bb9113f7e0c43cb10a6f2a6df42f`. Main and integration are unchanged.
