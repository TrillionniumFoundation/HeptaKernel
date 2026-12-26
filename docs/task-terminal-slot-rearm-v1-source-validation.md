# Task-slot source validation candidate — request revision R2

Status: **unexecuted**. The original six-file HIA candidate and all 535 complete expected inputs remain frozen. The earlier R1 request and driver remain unexecuted historical candidates; only this revised request is proposed.

## What changes

Add an isolated typed SOURCE interpreter and an ordinary Python test driver. The interpreter is a complete derivation of Onto VM `08b78fe782b717aed88dfa754871adc09fb6b853`; the four complete replacement spans are invertible back to that exact parent. It adds existing-language whole readonly loans, loan endings, exact boolean values, u32 values and typed scalar returns, plus three explicit root regions. It does not change the compiler, original HIA, five original helpers, shared modules or prior interpreters.

The repository's getcwd and disk walkers were read as existing ordinary multi-root examples. Their fixed component routes and loan/type interfaces do not directly admit this subject. The locked generic language runtime exposes scalar-only public arguments. No existing harness is imported to run this candidate.

## Execution boundary

The sole proposed job is ordinary `/usr/bin/python3 -I -S -B` running the new driver. It reads exactly seven frozen, single-link 0600 staged inputs: itself, the new VM, original HIA, independent language fixtures and three pieces of the unchanged 535-case JSON. It creates the pinned VM module metadata with `module_from_spec`, registers that module in `sys.modules`, then compiles and executes the exact VM bytes returned by the verified full read. No loader execution, second VM path read or bytecode-cache read occurs. It creates a fresh component output directory and runs five SOURCE methods once. Request revision R2 has a fresh base, driver basename and key; the immutable material basenames and `source-controls-r1` output leaf are retained.

The driver does not compile or call native code, start a child process, use a guest/default runtime, allocate kernel resources, perform adoption/lease, or invoke a historical refused harness. Only root may install the candidate and start the future job.

## Limits and language fidelity

The only execution configuration remains 65,536 instructions, 8,192 blocks and four active frames. Function/block parameters retain the 16-word compiler cap and the task entry has six physical words. The 64-line block bound is inherited from the Onto SOURCE interface; the fixed subject's largest block has 47 lines. No elevated profile exists.

The unchanged subject's conservative static overcount is 13,260 instructions and 3,110 blocks with four frames. This is a static upper bound, not a measured trace.

A readonly child suspends its parent for memory and call access. Reading the parent's length remains legal, matching the locked implementation. Derived loans end inside their block. Callees cannot end a caller's loan. Full u64 words are Python integers or decimal strings in JSON; no floating conversion is used. u32 and u8 wrap/shift widths are explicit.

## Tests prepared

- All 535 original task inputs and complete expected roots/stores: 144 successful transitions and 391 zero-write status refusals.
- 37 independent language runtime fixtures, including exact booleans, u32 wrapping, full u64 carriers, four frames, nested/sibling readonly borrowing, disjoint regions, aliases and precise fuel/bounds failures.
- 42 static parser-refusal fixtures for types, SSA, loans, effects, calls, edges, limits and invalid IR.
- Ten strict-observer corruptions, including a paired extra idempotent store, an invalid loan ending, a load attributed to a visited function without any load opcode, and borrow/end events attributed to a visited block without either loan opcode.

The driver compares complete root bytes, replays the recorded byte events, checks the frozen original store sequence, verifies opcode-source eligibility, and checks loan ID/parent-child balance and count consistency. It does not independently prove source load order or execution order across the memory-event and loan-event lists. A controlled fuel failure preserves any real write made before exhaustion; it is not reported as a zero-write task-status refusal. No failed-call context is invented.

## Expected outputs

Five small output roles are `report.json`, `inputs.json`, `unittest.stdout.txt`, `unittest.stderr.txt` and `unittest.log`. Three complete record streams are `task-cases.jsonl`, `language-conformance.jsonl` and `observer-refusals.jsonl`. The future job has explicit selection stdin and therefore 13 process durable files.

The task kernel's physical quiescence/reclamation and surrounding ledger consistency remain external prerequisites. Passing this SOURCE job would validate the bounded interpreter/transition tuple; it would not establish native, scheduler or physical reclamation qualification.
