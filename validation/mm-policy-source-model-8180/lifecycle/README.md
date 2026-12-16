# Lifecycle352 source-model evidence

This directory extends the unchanged snapshot/payload source-model evidence.
The main receipt records 2,526 actual source-model calls, including 17 steps
with persistent mutable allocations. `boundary/` records six additional
refusals for parent0/child1 and parent1/child1. All 2,532 calls in those complete
PASS receipts matched their independent expected status and complete bytes.

`boundary-attempt-01/` preserves an earlier analysis-driver representation
error after one already-checked init refusal. Including that call, the actual
source-model execution count is 2,533. The HIA source and fixed model were not
changed to correct the analysis assertion.

`cases.jsonl` contains all main case identity/status/counter receipts. It is
not a full raw input/output transcript; the pinned deterministic driver
constructs the inputs. `boundary/cases.json` also includes the full small
boundary inputs and expected-output hexadecimal bytes.

The metadata source, ABI, author, derivation and document are frozen in source
manifest `2ec831dfc3798d5872e924e0669ee8bd14c5b4aa`. Fixed model
`17640f77dd5ccaeb1a67042ca2006145cf1b286d` and payload oracle
`595e7d86152a18ba4cf63792ba8a0ac47469399e` remain unchanged.

Both independent review reports are included. The source review program is
retained with its original explicit workspace paths. All files are raw bytes
bound by the delivery manifest; no u64-bearing JSON was round-tripped through
JavaScript.

The component admits canonical live-child metadata only. It does not admit a
default parent0/child1 init identity, authenticate a task/MM or implement a
real guard or lifetime pin. No subject/compiler/linker/library/prelink/guest
execution occurred in this evidence work. Runtime activation and full Linux
acceptance remain unqualified.

See `docs/task-mm-policy-lifetime-source-model.md` for exact counts, write
sets, ordering, reproduction commands and all limitations.
