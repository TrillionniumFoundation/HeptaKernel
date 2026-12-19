# Static stack review of the new ready-selector closure object

This review is for the exact new `stack_bounded_dispatch` compile output. Its result is **STATIC_FIXED_FRAME_LIMIT_MET_WITH_CONDITIONS**. The conditional fixed-frame bound is **15,136 bytes**, below the unchanged declared limit of **15,352 bytes**, with **216 bytes** of remaining margin.

Runtime and general stack authority remain **HOLD**. This packet does not reuse the historical 196-case runtime result, launch the object, or establish a new scheduler/CAS/interrupt qualification.

## Exact evidence

- Complete HIA input: 85,613 bytes, Git `5830f63c108abc299d63ced1e45cbdebade3f0fe`, SHA-256 `3cee9d0d4aaf031b1029504c0a446bb6299e4964e01f37218a9c18c9d4fcf1b7`.
- New complete object: 73,120 bytes, Git `8bf6013c3dcbc8e5db53f79d1e816caa570f180c`, SHA-256 `e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4`.
- Complete text: 72,470 bytes, Git `0ad833a02d6690a0c46252981bf4cc857dca1199`, SHA-256 `1bc1323fc6b982cddbd2e825a0e5dd2eb2631b3d74c888720f79430360ba4058`.
- Exported `f0` wrapper: text offset 72,371, length 99. The wrapper calls the internal HIA `f0`; the two names refer to separate machine frames.
- New analysis source: `analyze-static-stack.py`, 33,838 bytes, Git `ec9ed6a8543cb6c8a3ae45b4c17bfa6f736e1ba1`, SHA-256 `a1094add0a29af911527889d129148d7f06c894f6b9aa6a309e74276a71c5320`.
- Complete result: `static-stack-review.json`, 58,133 bytes, Git `243bf7c490398088552959bbbdbca61bfc45ce20`, SHA-256 `9b3eb58fcfca9d7607e450a9a801d495b35540b99c28c425ab4c839b29f55a8d`.

The exact object and source also occur in the 140-original compile custody packet, READY `7e6cff53ba1f58183584c12f816d017684f67b0b`, under `validation/ready-selector-kernel-closure-8180/actual-01/custody/`. This static review does not repeat the compiler runs.

## Actual data-tool and analysis executions

One read-only standard `objdump -d -w -j .text` invocation produced the complete saved disassembly, terminal `7d6195`, exit 0. The tool's complete 396,336-byte executable was hashed before use and checked again by the analyzer; its SHA-256 is `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`. The executable itself is a system analysis-tool dependency, not an archived target or a reproduced subject execution.

The complete 656,037-byte disassembly stdout has Git identity `7ff647b8a6260fb63f47725ada246aca29d72e99` and SHA-256 `d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4`. Its stderr is empty.

The new independent Python analyzer then read only fixed data and the data-tool identity. It completed with terminal `baa109`, exit 0, with complete saved stdout and empty stderr. It did not launch any process. Its result source and all inputs were completely postread before success. There was no failed analysis attempt and no target/compiler/old-method execution in this review. Earlier exploratory data-read terminals are retained as observations and do not replace the complete analyzer result.

## What the static checks establish

The analyzer checks a fixed ELF64 x86-64 relocatable object and binds its exact text and export. It matches every byte of text to the saved disassembler's raw instruction bytes, with contiguous coverage and no omitted bytes. Relative branch and CALL targets are independently calculated from their encoded displacements and compared with the disassembler's text.

The observed image contains:

- 12,069 decoded instructions and 33 machine frames: 32 HIA functions plus one export wrapper.
- 42 direct call sites, including the wrapper's call; the 41 HIA calls match the source's complete local call edge multiplicities.
- 12,128 checked control-flow edges and 57 join nodes. Every instruction is syntactically reachable from its own function entry. No branch can re-enter a frame/parameter prologue or fall through into another function.
- 104 normal return sites with checked LEAVE/RET encodings and balanced RSP/RBP state. Trap terminators are excluded from normal-return reasoning.
- 7,656 checked direct frame references and 84 checked compiler-created frame address escapes.
- 42 complete caller argument-vector and result-vector checks. Each call's two encoded frame-relative LEAs are initialized on every incoming path; both ranges fit the caller's allocated frame, are mutually disjoint, and avoid the saved frame-control/return-pointer slots. The fixed internal ABI uses 16-byte argument strides and an eight-byte result write, including the private u32 helper's internal return slot.
- No unknown instruction mnemonic, dynamic stack adjustment, indirect call target, or recursive direct-call cycle in this exact object.

Every function's instruction count, frame allocation, direct calls, call-vector bounds, joins, return sites, and transitive bound is retained in the complete result. The analyzer does not import or invoke the old `bound()` function or any project test.

## Bound and conservative witness

For each machine frame, the recurrence is:

`B(function) = allocation + 8 bytes saved RBP + 8 bytes entry return address + maximum B(callee)`.

The empty callee set contributes zero. The bound is referenced to the stack position immediately before the external CALL pushes the wrapper's return address. All syntactic direct calls remain in the graph; branch feasibility is not used to shrink the bound.

| Frame in the largest graph witness | Local allocation | Allocation plus saved RBP and return address |
|---|---:|---:|
| Export wrapper f0 | 160 | 176 |
| Internal f0 | 2,512 | 2,528 |
| f32 | 2,976 | 2,992 |
| f17 | 1,584 | 1,600 |
| f9 | 1,616 | 1,632 |
| f6 | 2,128 | 2,144 |
| f4 | 2,304 | 2,320 |
| f2 | 1,728 | 1,744 |
| **Total** | **15,008** | **15,136** |

The largest graph path that passes through the new selector pair is `wrapper → f0 → f32 → f20 → f26 → f38 → f39`, with a conditional bound of **11,840 bytes**. The new pair is not on the largest graph witness for this object. This is a conservative graph result, not an observed runtime trace.

The limit is taken unchanged from the pinned original test source: `16376 - 512 - 512 = 15352`. The complete original test text is retained only as a data reference. The two 512-byte reserves are declared contract values, not new runtime measurements. The remaining 216-byte margin does not justify adding unmeasured callbacks, handlers, or other frames.

## Explicit unresolved conditions

The fixed-frame result assumes one synchronous, nonnested invocation, intact code and saved control slots, and valid normal direct-call/return behavior. The analyzer proves the compiler-created frame-vector spans; it does **not** prove that every caller-supplied ready/state/frame address is disjoint from every active stack frame.

External memory aliases and writes through those addresses remain a separate obligation. Interrupt, exception, trap-handler, nonlocal-transfer, and nested-callback stack consumption are outside this model. In particular, normal instruction decoding does not qualify the privileged or trapping instructions for execution in a runtime environment.

No real stack region, guard-page layout, live canary, scheduler invocation, CAS outcome, or guest boot was observed. General stack authority, runtime qualification, and historical-result inheritance remain false. No budget or source was changed to obtain this result.

## Preservation

The packet retains complete method/result text, original execution records and full stdout/stderr, fixed input identities, and a data archive of the local review evidence. Archive metadata records the exact whole identities and safe data-only member modes. No archived method or object is executed during preservation.

A valid handoff requires the original successful analyzer terminal and its complete stderr, not the existence of a JSON file alone. This invocation has exit 0 and no analysis failure marker. Independent peer review is published separately when available.
