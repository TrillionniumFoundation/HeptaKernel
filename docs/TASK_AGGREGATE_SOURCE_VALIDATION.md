# Aggregate-owner ordinary SOURCE consumer

Status: frozen, unexecuted candidate. This is a new isolated consumer for the two logical aggregate-owner entries. It does not replace the task-slot R2 consumer, TLS v2, PIT v3, selected-return routines, the compiler, or any default runtime.

## Fixed subject and language

The subject is the unchanged 24-function aggregate-owner HIA, Git 61e004b33c91a8a4e34abd02273dd14a0f01aa49. The authority-check entry reads one complete region; the rearm-plan entry reads authority and request regions and writes a separate output region. The existing ABI remains readbuf / readbuf,readbuf,mutbuf with unsigned 64-bit status results.

The new interpreter derives from task-slot R2 VM 7043aba5c975f71358606a86874d9ad7aaaf2265. It interprets existing locked operations, including readonly range borrowing, complete-range copy/fill, unsigned subtraction, comparison and scalar selection. The language binding contains the actual subview and disjoint overlays, locked backend emitter, runtime and prelink source identities. It does not claim to have recovered or executed the unavailable generated compiler candidate.

A derived readonly range retains its public root and parent. A live child suspends parent memory and call access. Sibling readonly loans and read-only public aliases are permitted; nonempty mutable public regions must be disjoint. Copy requires separate capability roots. Copy/fill check every complete range before the first access, including zero-length requests. Exact-end empty ranges are valid; beyond-end empty ranges are refused. All loads and stores are recorded byte by byte in order. Returned memory and loan offsets are public-root-relative in this new component; the old consumer is unchanged.

## Fixed execution and text bounds

Execution limits remain 65,536 IR instructions, 8,192 blocks, four active frames, 64 lines per block, 16 parameter words and six public parameter words. Every nested call shares the same counters and fuel. A range opcode costs one IR operation, and every affected byte is separately counted and observed.

Only the separate component's source inventory bounds change to 131,072 ASCII bytes, 4,096 lines, 32 functions and 96 blocks per function. These admit the frozen 24-function body; they do not increase execution fuel or the target compiler's parameter limit.

## Complete independent inputs

All 260 fixed original cases are materialized for both entries: 520 planned subject calls. The independent record model supplies full initial and final roots. Authority checking has 103 planned successes; rearm planning has 55. Successful planning has an exact 3,096-byte store sequence; refused planning and authority checking must not write. The five bounded JSON parts concatenate to the frozen complete input text.

The 134 language fixtures retain the parent's 37 runtime and 42 parser cases, adjusting only the two tests for component text-size and line-count bounds. They add 34 runtime and 21 parser cases for range borrowing, nested extents, parent suspension, zero/exact-end, invalid full ranges, copying/filling, partial effects before failure, and full-width scalar operations. All fixture outcomes are planned until the unique SOURCE run executes.

The five test methods cover frozen helpers, both entries, independent language behavior, parser refusals and 13 observer corruptions. Planned totals are 135 parses, 578 calls, 554 returns and 170,308 stores. The 24 call/return differences are entered exceptional runs; 13 pre-call refusals do not increment calls. These are predictions, not observed results.

## Observer and failure boundary

The observer compares complete roots and guards, replays recorded byte events, checks the frozen original store sequence, binds load eligibility and range-loan sites to parsed opcodes, balances loan IDs/parents, and verifies counters. It does not independently prove source-load order or execution order across the memory-event and loan-event lists. Failed runs expose actual backing bytes and global counter deltas; no absent failure context or event trace is invented.

## Ordinary request and outputs

The driver compiles exactly the VM bytes that passed the original fixed-file identity checks, with dont_inherit=True, into a module with its normal filename and module registration. It does not invoke loader.exec_module or reread the VM through import caches.

The request inherits the actual task-slot R2 ordinary Python interface: ten fields, -I -S -B, LC_ALL=C.UTF-8, TZ=UTC, one GiB, 1,200 seconds, nice 10, explicit selection stdin, and omitted CPU field. Only args, idempotency_key and stdin change. Nine future data files are create-only and require 0600, a single link, complete fixed-version readback and a separate root release. No stage write or process start is authorized by this candidate.

The fresh source-controls-r1 directory produces report.json, inputs.json, unittest.stdout.txt, unittest.stderr.txt, unittest.log and three JSONL streams. The unittest.log stream is the framework log; process stdout is only a compact summary. Initial qualification needs five complete critical files, all 13 actual process durables, actual authority/EOF/directory records, and complete before/after metadata for the three raw streams. Metadata alone does not establish full raw-body archival.

## Physical owner boundary

The plan is a pure state computation. Real serialized ownership, quiescence, teardown/allocation and atomic installation remain external prerequisites. A valid logical record, boolean or receipt does not prove physical resource reclamation. The new record must not be sent directly to the old selected-return contract.
