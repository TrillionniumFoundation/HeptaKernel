# Per-CPU add_batch loop planning and failed-CAS numeric projection

This inactive HIA component supplies the missing numerical step between the existing committed-as batch calculation and the existing protected slow-fold arithmetic. It computes the next loop route and the exact 32-bit compare-exchange operands. A second entry computes the loop cursor after a failed size-4 x86 compare-exchange and makes the same route decision again.

This is a source-only delivery. No HIA parser, model, new validator, Python AST, compiler, linker, native entry, library, provider, guest or CI has been run for it. There is no runtime or kernel-memory publication path. Existing fold33a2, batchef5, the original views compiler, its profile and its lock are unchanged.

## Exact source and selected Linux branch

The new source is `src/linux_percpu_counter_add_batch.hepta`, Git `eac465e7da9c0ec804cbb77770ebc1e69dabf91a`, 10,249 bytes, SHA256 `5561a260183576ed5ab72ced61ea224bfff49b1b1aa03473a94d85c89cc48fa1`.

The C reference is gregkh/linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, especially `lib/percpu_counter.c` and the complete per-CPU/macros/math headers preserved in this delivery. The declared profile is CONFIG_SMP plus CONFIG_HAVE_CMPXCHG_LOCAL, x86-64 LP64 and little endian. It describes which source branch and numeric widths the component represents. It does not report an observed Kconfig or an executed kernel.

In this branch, the C loop first reads the signed32 local counter into a signed64 `count`. It then checks the absolute magnitude of `count + amount` against signed32 `batch`. A threshold hit enters protected slow handling. Otherwise it attempts a local compare-exchange. A failure updates the expected-value cursor and repeats the threshold test; a success terminates the loop. The IRQ-save fallback implementation and UP inline behavior are outside this component.

The existing `linux_percpu_counter_fold.hepta` computes the later slow arithmetic from a fresh protected local observation. It does not choose this threshold or perform this retry transformation. The existing `linux_vm_committed_as_batch.hepta` supplies a separate batch-number calculation. Neither existing function is duplicated or called here.

## Two ordinary view interfaces

Both exports have signature `(readbuf, mutbuf) -> u32`, effects `read, write, trap`, and four machine argument words. The private shared planner has five machine argument words, within the unchanged six-word views profile.

| Entry | Input | Output | Numeric meaning |
|---|---:|---:|---|
| `native_linux_percpu_counter_add_batch_plan_snapshot` | 24 bytes | 40 bytes | One threshold/operand plan from a complete loop cursor |
| `native_linux_percpu_counter_add_batch_retry_snapshot` | 32 bytes | 40 bytes | Low32-only cursor replacement after a supplied failed-CAS observation, followed by the same plan |

The first three input words are the full64-bit loop cursor, full64-bit signed contribution bit pattern, and low32 signed batch bits. Only the batch word's high32 bits are ignored. The retry entry adds a fourth word containing the low32 value observed by the failed CAS; its high32 bits are ignored.

For an initial real loop plan, the first word must be the actual signed32 CPU-local read converted to signed64. For a later plan it must be the full updated loop cursor. The component does not freshly truncate or sign-extend that cursor. Arbitrary packed cursors also receive a defined numeric result, without a claim that they are reachable from the original real loop.

The output contains five complete little-endian wire words:

| Offset | Word | Meaning |
|---:|---|---|
| 0 | numeric route | 0 proposes a local CAS attempt; 1 selects protected slow handling |
| 8 | full cursor bits | Initial supplied cursor, or low32-replaced retry cursor |
| 16 | sum bits | Cursor plus amount modulo2^64 |
| 24 | expected low32 | Zero-extended32-bit CAS expected operand |
| 32 | desired low32 | Zero-extended32-bit CAS desired operand |

The two CAS operands are actionable only on route0 and only by a separately qualified architecture operation using the authentic CPU-local location. Route1 still produces the full record, but it grants no protection and the operand fields are not an instruction to issue CAS.

The public status is separate from the route. Status0 means the ordinary record was fully written. It does not mean a CAS succeeded. Status1 means an exact shape mismatch and preserves the whole output, with zero payload byte loads or stores. No other numerical rejection was added. Linux's original C function returns void; these private buffer statuses do not change its interface.

## The failed-CAS width matters

The complete fixed x86 header declares `__pcpu_type_4` as `u32`. The counter's signed32 type selects the size4 operation through `__pcpu_size_call_return2bool`. The x86 macro converts the supplied expected-value pointer to a `u32 *`, obtains a32-bit expected value, and on failure stores the observed32-bit value back through that pointer.

Here the original pointer is `&count`, where `count` is signed64. Under the stated little-endian layout, failure therefore replaces only the low32 bits; the old high32 bits survive. This behavior is represented exactly as a conditional numeric transform:

```text
next_cursor = (old_cursor - (old_cursor & 0xffffffff))
              | (failed_observation & 0xffffffff)
```

The subtraction zeros the old low32 without borrowing from higher bits. The OR inserts a disjoint low field. It is not a fresh signed32-to-signed64 conversion. Starting from the original signed32 read, the cursor's high half is initially either zero or all ones and remains that way through these replacements.

For example, old cursor1 and observed low word0xffffffff produce cursor0x00000000ffffffff, not signed64 minus1. Conversely, old cursor0xffffffffffffffff and observed low word1 produce0xffffffff00000001, not positive1. Those changed signs and magnitudes can change the next threshold result.

Failure also does not require the next route to be slow. With old cursor1, observation0xffffffff and amount0xffffffff00000001, the new sum is zero, so a positive batch32 selects another CAS attempt. These examples are handwritten numeric derivations, not model or native observations.

The module does not fabricate a failed-CAS event. It receives a packed observation whose relation to an actual prior attempt remains a caller obligation. A supplied pointer, token, Boolean or numeric record cannot establish that relationship.

## Declared arithmetic and the abs-minimum obligation

Let C and A be the full cursor and amount bit patterns. The component defines S=(C+A) modulo2^64. Let B be the low32 batch sign-extended to64. It defines magnitude M=S when S is nonnegative, otherwise M=(0-S) modulo2^64. It chooses slow precisely when signed64(M) is at least signed64(B).

The source implements the final comparison by XORing each operand with2^63 and using the original unsigned comparison operation. The sign-bit bias maps signed order to unsigned order, including negative batch values. It obtains the expected/desired operands by low32 casts, followed by zero extension for the wire representation. There is no saturation, nonnegative clamp, absolute unsigned comparison, unit conversion or synthetic positive-batch restriction.

For signed sums that fit64 bits and are not S64_MIN, the threshold and operand relation follows directly from the fixed original C expressions. At S64_MIN, the declared wrapping negation returns the same negative bit pattern. This is below every signed32 batch, so the new numeric component chooses route0.

**Equivalence of that S64_MIN result to actual original C compiler output is still unqualified.** The fixed Linux `math.h` expressly identifies signed minimum as a case without a representable positive result. The original Makefile contains `-fno-strict-overflow` and `-fno-strict-aliasing`; the [GCC14.2 code-generation manual](https://gcc.gnu.org/onlinedocs/gcc-14.2.0/gcc/Code-Gen-Options.html) documents wrapping addition/subtraction/multiplication options. Those texts explain the chosen numeric profile but do not bind a concrete compiler invocation or prove its lowering of this macro. Signed-addition overflow cases and the minimum-absolute case require their own later target-semantics evidence.

The source does not add a value refusal to avoid that boundary and does not label a synthetic extension as completed Linux compiler qualification. Its deterministic bit-vector result, future finite source-model observations, original-compiler object evidence and live CAS behavior remain distinct stages.

## Reads, stores and original profile

The plan entry reads whole words at0,8,16; retry reads0,8,16,24. All input words are captured before the first store. The shared numeric planner performs no more input reads and writes all five output words at0,8,16,24,32. The exact-shape refusal branch has no calls or payload memory operation.

The unchanged 2,403-byte `data_rlimit_read_word` and `data_rlimit_write_word` suffix is copied byte-for-byte from frozen fold33a2 and is also identical to the suffix in batchef5. The helper's eight-byte loops and checked shifts retain their original trap effect. The new source uses only the existing integer, Boolean, comparison, view, call and branch operations. No new instruction, parser, interpreter or validator is introduced.

Both views must be fully backed and stable, and the output must be disjoint from all other live arguments and active stack. Those are original borrowed-view caller preconditions. The source establishes neither physical ownership nor an external pointer's validity, and it performs no runtime alias check.

Literal text counts are5 functions,24 blocks,95 typed statements,1 unit store statement,24 terminators and14 local call sites; they are not a parser result. The expected original metadata is HIALVW01/version1, two export records of320 bytes plus a32-byte header, totaling672 bytes. Both records have parameter codes[6,7], result code3, effects14 and contract1, with no imports or external calls. No actual object or metadata exists in this package.

## What a real producer still has to do

A future producer must obtain the actual initial CPU-local signed32 value and retain the complete64-bit loop cursor. On route0 it must issue the actual size4 local compare-exchange with authentic storage and the planned operands. A real success terminates the original operation. A real failure must preserve the cursor high32, supply the actual observed low32, and reevaluate the same threshold.

On route1, the original protected slow path must acquire its real lock/IRQ protection and then reread the current CPU local count. The original source explicitly permits the CPU or value to have changed before that reread. This new output cursor is therefore unsuitable as a substitute for the fresh local observation consumed by fold33a2.

The packed expected and desired words are not an8-byte native counter layout. This module grants no permission to write the real counter, use CAS, alter IRQ state, migrate a task, charge memory or publish vm_committed_as. It updates only the caller's ordinary output buffer. No runtime route or authority record has been activated.

The source-relation file retains15 complete fixed reference files totaling232,344 bytes, the literal helper identity, the exact C macro relation, the handwritten edge examples and all remaining target obligations. The official GCC manual is an additional cited reference, not a claimed archived compiler input. Independent source review, original-model evidence and original compilation are pending. Full Linux acceptance remains HOLD.
