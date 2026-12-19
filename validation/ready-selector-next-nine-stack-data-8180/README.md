# Exact-object stack review for the next nine ready-selector candidates

**The new stack object meets the unchanged conditional fixed-frame limit.** The entire 73,120-byte new object is reconstructed from the old object by changing exactly three four-byte CALL displacements. The maximum remains **15,136 bytes**, against the declared **15,352-byte** limit, leaving **216 bytes**. The maximum path that passes through the new selector is **13,568 bytes**.

This package records one new data analysis. It does not qualify runtime execution, general memory authority, interrupt/exception stacks, nested callbacks, guard pages or the historical 196 runtime cases.

## Exact inputs and original compilation

The source snapshot is `2079ec1e15bcb634c6c3a569e22a577464dacace`. It publishes the nine candidates under `validation/ready-selector-next-nine-source-8180/candidates/src/`; production source adoption is a separate ROOT action.

| Data | Bytes | Git blob |
|---|---:|---|
| Old complete stack object | 73,120 | `8bf6013c3dcbc8e5db53f79d1e816caa570f180c` |
| New complete stack object, both original copies | 73,120 each | `ee8035b0ebab314f02a2bfa7f262f80721dd24bd` |
| Old full HIA source | 85,613 | `5830f63c108abc299d63ced1e45cbdebade3f0fe` |
| New full HIA source | 85,613 | `d4de068775008199b30699cd89f756220d5b8f6a` |
| Preserved complete old disassembly | 656,037 | `7ff647b8a6260fb63f47725ada246aca29d72e99` |
| Prior complete conditional stack report | 58,133 | `243bf7c490398088552959bbbdbca61bfc45ce20` |
| New original compiler campaign report | 25,994 | `f449e73160bef2534e1fdb025e6e75f2cace8a4c` |
| New original outer execution record | 3,044 | `7de0a8956adbb063e8bd65fcde3d79c74f4c18f3` |

The old object SHA-256 is `e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4`; the new object SHA-256 is `8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469`.

[inputs.json](inputs.json) pins all **19 complete files / 1,299,566 bytes**, including both new object copies, both the compiled and published candidate source, the old analyzer source as text, the prior independent peer, and the complete new driver/plan/report/terminal/streams. The new pair is joined to its original observer terminal and to the original campaign initial `8fabd2` / session `68002` and terminal `51c18d`, exit 0. The campaign recorded 18 new host-compiler calls across nine pairs; the stack pair accounts for two. The data reviewer made no compiler call.

## Complete object difference

The ELF64 ET_REL header, all seven sections, three symbols, public `f0` wrapper, empty relocations, nonexecuting-stack note, padding and full layout are unchanged. Text starts at file offset 64 and contains 72,470 bytes. Every byte outside the three listed operand slots is identical.

| Caller / source block | Text CALL address | Object operand offset | Old target | New target | Old rel32 | New rel32 |
|---|---:|---:|---|---|---:|---:|
| `f12 / choose` | 23,659 | 23,724 | `f13` at 20,002 | `f38` at 70,373 | -3,662 | 46,709 |
| `f10 / preempt` | 27,047 | 27,112 | `f13` at 20,002 | `f38` at 70,373 | -7,050 | 43,321 |
| `f31 / choose` | 57,738 | 57,803 | `f27` at 45,881 | `f38` at 70,373 | -11,862 | 12,630 |

The actual instructions are `e8b2f1ffff -> e875b60000`, `e876e4ffff -> e839a90000`, and `e8aad1ffff -> e856310000`. The E8 opcodes remain unchanged. The actual changed-byte set consists of 12 bytes at the four-byte ranges beginning at the three object offsets.

The new method derives these sites from the fixed source callsite relations, exact frame entries and raw old CALL operands. It checks each signed displacement against its old target, reconstructs the entire new object, and performs the reverse reconstruction. The full source also has exact forward and inverse reconstruction using only these three target substitutions. Every function header, ABI, effect set and entry label is preserved.

## Frames, vectors and graph

The preserved old disassembly is read as data. All **12,069 instruction records** partition and match the entire old text. No new disassembler was launched, and the package does not represent the old disassembly as a new disassembly of the changed target operands. Actual new E8 targets are decoded directly from the new object bytes.

The reviewer independently checks:

- All **33 machine frames**: 32 internal HIA functions and the public wrapper.
- Complete prologues, allocation immediates, parameter captures, normal intra-frame CFG states and joins.
- **104** normal return patterns and **7,656** direct frame windows, including overlap checks against the saved result-vector pointer slot.
- **41** HIA source calls and **42** machine calls, including the wrapper call.
- Both frame-relative pointer LEAs for every call, their dominance at the callsite, the exact result-slot read, and all **42** complete old/new argument/result vector windows.
- Every original per-frame recursive value, as well as the original global and through-selector bounds.

All three changed calls retain a three-u64-input / one-u64-output ABI. The internal argument stride is 16 bytes: three eight-byte scalar reads cover 40 bytes, and the result write covers eight bytes. These complete spans fit their caller allocations, remain disjoint and stay before the saved control slot. The unchanged u32 helper is also included in the complete call-vector checks.

A new iterative topological evaluation processes every syntactic edge. It rejects a cyclic graph and does not prune calls based on unproved branch feasibility. Its recurrence is:

`B(frame) = allocated bytes + 8 saved RBP + 8 entry return address + max B(callee)`

The measurement reference is immediately before the external CALL pushes the public wrapper entry return address.

| Frame | Old transitive bound | New transitive bound |
|---|---:|---:|
| `f12` | 3,760 | 4,448 |
| `f10` | 5,584 | 6,272 |
| `f31` | 3,120 | 3,808 |

The other 30 frame values are unchanged. The global maximum chain remains:

`export_wrapper_f0 -> f0 -> f32 -> f17 -> f9 -> f6 -> f4 -> f2`

Its total remains 15,136 bytes. The through-selector maximum now follows:

`export_wrapper_f0 -> f0 -> f32 -> f17 -> f10 -> f12 -> f38 -> f39`

Its total is 13,568 bytes. This path selection differs from the old 11,840-byte through-selector path. The global maximum still comes from the other branch.

## Conditions retained

The bound is conditional on one normal synchronous, nonnested invocation of this exact public wrapper, valid unmodified code and saved control slots, and caller-supplied state/object memory disjoint from active stack control and live frames.

Interrupts, exceptions, trap-handler frames, nonlocal transfers, callbacks and nested invocations are outside the recurrence. The declared limit is still `16,376 - 512 - 512 = 15,352`; the 512-byte overhead and canary reserves are declared contract values, not new measurements. The 216-byte margin does not admit additional unmeasured frames.

General stack authority and runtime qualification remain **HOLD**. No historical 196-case result is reused, and no source-to-machine semantic-equivalence claim is made.

## Actual new data executions

The exact new method is [review-stack-difference.py](review-stack-difference.py), Git `6c0fbec6d10652ce792c08a7c0e07e555e5e6f1f`, 40,693 bytes. Its fixed input plan is Git `1288627d2ac6710a2e5a35aa73fc1707ff59e8bb`.

| New data phase | Original terminal | Exit | Complete stderr |
|---|---|---:|---:|
| Fixed input copying and whole readback | `5e0d06` | 0 | 0 bytes |
| Isolated AST-only preflight | `8140cc` | 0 | 0 bytes |
| First and only new difference analysis | `19c19f` | 0 | 0 bytes |

The AST-only preflight parsed 9,456 nodes without importing or invoking the analysis module. The subsequent data analysis took 0.361585844 seconds in its original tool terminal. It read every fixed input and original origin again before saving success. One earlier tool request was aborted before dispatch; it did not start an analysis process.

The complete result is [actual-result.json](actual-result.json), Git `c560f0bc36d1ed51f97310b8948f8129234fa485`, **108,866 bytes**, SHA-256 `8e5ae302667af6ae587f82cecd1b226bf210b0ee04554e7239c1d717d05c3160`. [original-executions.json](original-executions.json) preserves each original command and terminal without substituting a rerun.

The old analyzer source is only hashed and retained as text. This author invoked no old analyzer, old project method, compiler, target object, native unit, guest or objdump. The full originals archive and its member index preserve the selected input data, all new method sources, the original result/streams/terminals and this explanation. Preservation is a separate data-only operation and does not rerun any producer.
