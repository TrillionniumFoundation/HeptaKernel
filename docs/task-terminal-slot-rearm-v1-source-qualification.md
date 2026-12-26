# Consumed task-slot rearm: current SOURCE qualification

`native_task_consumed_slot_rearm_v1` has passed one frozen ordinary SOURCE execution and the independent root review of its complete test and process originals. The current machine-readable record is [task-terminal-slot-rearm-v1-source-qualification.json](../compatibility/task-terminal-slot-rearm-v1-source-qualification.json). The frozen ABI and original authoring documents preserve their pre-execution snapshot; this document and the separate qualification record describe the completed SOURCE run.

The implementation is [src/task_terminal_slot_rearm_v1.hepta](../src/task_terminal_slot_rearm_v1.hepta), Git identity `b710ef155b78fb49896c8d5e44ca79bf86ff9516`. Eleven complete source, model, fixture and validation files are preserved with their frozen identities. Their complete source bundle contains 2,799,437 bytes of file bodies.

## Exact operation

The entry takes three complete, allocated roots:

| Parameter | Kind | Exact bytes |
| --- | --- | ---: |
| request | readbuf | 64 |
| ledger | mutbuf | 128 |
| reply | mutbuf | 32 |

It validates full u64 identities and the complete existing canonical ledger before changing a consumed child slot into a fresh LIVE incarnation. Success advances both the registry epoch and child incarnation by one, installs the requested child PID and matching TGID, retains parent linkage and clears the old terminal fields. Reusing the same PID is allowed only with the new incarnation. The old epoch and handle cannot authorize a replay.

| u64-encoded component result | Condition |
| ---: | --- |
| 0 | Logical rearm succeeds |
| -22 | Root size or request format is invalid |
| -5 | Ledger is not canonical |
| -11 | Expected epoch or parent/child identity is stale |
| -114 | Matching canonical child is not CONSUMED |
| -75 | Epoch headroom or incarnation is exhausted |

The registry must have at least three increments remaining at admission: rearm, a subsequent normal-terminal publication and consumption. No wrap or reset-to-one fallback exists. Every refused target case preserves both mutable roots. A successful case performs 120 byte stores across the ledger and reply.

The caller supplies authenticated, disjoint roots and exclusive serialized ownership. Physical teardown, old-reference quiescence and any required terminal/accounting retention must be established by the real resource owners. The routine's reply describes a logical transition; it does not establish those external conditions. Writing the registry epoch last within the ledger does not make the multi-byte operation atomic or crash-safe.

## Fixed implementation and consumer

The HIA object has seven functions, 42 blocks and 348 non-terminator instructions, or 390 lines when terminals are included. It uses at most four typed parameters, six physical parameter words and four active source call frames. Five complete original terminal/wait helpers are preserved byte for byte.

Consumer revision R2 executes the exact previously checked VM byte string using `compile(...)`. The earlier R1 consumer remained unexecuted after review found that its loader could reread a path or cache after validation. R2 also checks observed load/borrow/end source sites. The record does not claim an independently reconstructed source-load order or cross-list memory/loan event order.

The unchanged SOURCE limits are 65,536 charged instructions, 8,192 blocks, four call frames, sixteen typed and physical parameters, and 64 lines per block. These limits apply to each invocation; the counters below are totals over the suite.

## Actual execution and tests

There was one source process start, job `1a2afb889e9-d253-2a996`. It returned exit 0, with 206 stdout bytes, zero stderr bytes and complete durable output. The explicit selection stdin was 2,536 bytes.

The complete original `unittest.log` is 753 bytes and records five methods, zero failures and zero errors:

1. Frozen helpers and interface.
2. All 535 original task cases.
3. Independent language runtime fixtures.
4. Independent parser-refusal fixtures.
5. Strict observer-refusal controls.

The 535 task cases contain 144 admissions and 391 refusals. Language conformance includes 37 runtime fixtures and 42 parser refusals. Of the runtime fixtures, ten refuse before entering a call, seven fail in a controlled way after entry and twenty return normally. Ten additional observer controls reject deliberately damaged observations.

| Actual aggregate counter | Value |
| --- | ---: |
| Parses | 80 |
| Root calls | 562 |
| Normal returns | 555 |
| Internal calls | 20,794 |
| Charged instructions | 2,356,812 |
| Blocks | 369,789 |
| Loads | 135,504 |
| Stores | 17,284 |
| Loans started | 1,247 |
| Loans ended | 1,247 |

The call and return accounting is explicit: 562 calls are 535 target calls plus 27 entered language calls; 555 returns are 535 target returns plus twenty language returns. The store total includes 17,280 target stores, three successful-language stores and one store that occurred before a controlled fuel failure. Entered failures are not represented as having zero effects.

## Complete original evidence

Root verified seven staged inputs, 2,749,755 bytes and 45 fixed-version pages before the source start. All 323 capture checks passed. Twenty-six original connection errors from an initial parallel read were retained; only missing pages were later recovered sequentially. Successful pages and writes were not repeated.

The execution collection contains eighteen complete original files and 55,583 bytes. Five critical files total 9,692 bytes, captured in three actual binary pages; the two empty redirected logs retain real before/after metadata and no invented pages. Thirteen process durables total 45,891 bytes and were captured by one complete UTF-8 batch with individual before/after metadata. The runner's actual mode is 0700; other process files are 0600.

Root replay passed 85 critical capture checks, 162 durable capture checks, 106 functional report checks, 24 process checks, ten authority checks, eight summary checks and 35 raw-metadata checks. All 48 collector read calls are matched to their original record identities. The UTF-8 batch container uses the actual tag `utf8_batch`; the one-literal reader adaptation and original diagnostic are retained, with all original records unchanged.

The three raw streams total 7,012,164 bytes. Their complete metadata is bound to the successful report and their reported 624 rows: 535 task rows, 79 language rows and ten observer-refusal rows. Full raw-body archive and independent per-record semantics are separate pending qualifications at this checkpoint.

## Aggregate lifecycle integration

Root independently reproduced the 412-check aggregate-boundary review against sixteen current-main source/ABI/document inputs and the two frozen rearm candidate inputs.

The existing TLS authority contract accepts registry epoch 1 for its LIVE phase, 2 for WAITABLE and 3 for CONSUMED. Rearming the consumed ledger advances it to epoch 4. That ledger remains valid for the generic terminal owner, but the unchanged TLS authority rejects it. The existing contract explicitly declares no slot reuse.

A separate aggregate lifecycle version must bind the new generation consistently across copied child identities, phase, saved frame, TLS ownership and accounting. TLS's embedded ledger and the wait4/rusage live ledger are distinct objects; aliasing the 336-byte live aggregate onto TLS+640 would overwrite existing request/workspace fields. Parent cumulative usage must survive, while the prior child's event and usage contribution must retire before a new producer publishes the next child's actual usage.

The original four-frame rearm graph also means a naive wrapper creates a fifth frame. Integration must resolve that graph rather than silently increase the frozen limit. Physical resource quiescence and reclamation remain obligations of their actual owners.

## Review entry points

- [Root result](../validation/task-terminal-slot-rearm-v1/source-r2/root-result.json), [object map](../validation/task-terminal-slot-rearm-v1/source-r2/root-row-map.json) and [final qualification](../validation/task-terminal-slot-rearm-v1/source-r2/root-final.json).
- [Replay guide](../validation/task-terminal-slot-rearm-v1/source-r2/REPLAY.md).
- [Frozen ABI](../compatibility/task-terminal-slot-rearm-v1-abi.json).
- [Current SOURCE qualification](../compatibility/task-terminal-slot-rearm-v1-source-qualification.json).

This increment qualifies bounded SOURCE behavior and original process provenance. Native compilation, native execution, selected-return integration, physical task reuse and complete Linux acceptance remain open. Existing default paths and global completion gates retain their prior status.
