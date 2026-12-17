# Captured per-CPU counter sums

The new `linux_percpu_counter_sum.hepta` component computes the numeric sum of an already captured global count and a length-delimited list of captured local counts. It adds two SMP projections: the ordinary sum and the sum with the original final negative-to-zero clamp. Both non-SMP sum roles reuse the existing captured-count identity export.

This package contains HIA source, its ABI, exact upstream/configuration mapping, a conditional source derivation, and fixed original inputs. It has not been parsed by a HIA validator, interpreted, compiled, linked, or called. It does not change an existing source, compiler, profile, effect rule, or runtime path.

## Pinned Linux behavior

The reference is `gregkh/linux` commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete source copies and per-function bytes are fixed in the configuration map and source relation:

| Reference | Exact Git blob | Relevant behavior |
| --- | --- | --- |
| `include/linux/percpu_counter.h` | `3a44dd1e33d241589fce9fb8b629cd6fa32c6a12` | SMP wrappers at lines 97–106; UP wrappers at lines 245–253 |
| `lib/percpu_counter.c` | `2891f94a11c654958fb52f8d965d06b62719500c` | `__percpu_counter_sum` at lines 171–185 |
| `mm/util.c` | `bf0513d1d3d0866759c84340ba892c338849c3c8` | `vm_memory_committed` at lines 937–940 calls `percpu_counter_sum_positive` |

The SMP implementation takes the existing raw spinlock with IRQ save, reads the global `s64`, and adds each selected `s32` local value. Selection is the union of `cpu_online_mask` and `cpu_dying_mask`; a CPU in both masks contributes once. It releases the lock and restores IRQ state before returning.

The positive SMP wrapper clamps the final sum. It does not clamp the global value or each intermediate addition. The UP positive wrapper delegates to the UP positive read, which returns the global count directly. Its expectation that the count should be nonnegative is not a conditional clamp in the function body.

| Actual configuration and original role | Numeric export | Ordinary input |
| --- | --- | --- |
| SMP `percpu_counter_sum` | `native_linux_percpu_counter_sum_smp_snapshot` | Global plus captured local list |
| SMP `percpu_counter_sum_positive` | `native_linux_percpu_counter_sum_positive_smp_snapshot` | The same complete list |
| UP `percpu_counter_sum` | Existing `native_linux_percpu_counter_read_snapshot` | Exact 8-byte global |
| UP `percpu_counter_sum_positive` | Existing `native_linux_percpu_counter_read_snapshot` | Exact 8-byte global, including negative patterns |

The existing identity source is `194197f3b1a5be924c018c2ea7ea2894670f3e2c`; its ABI is `743884a9dd93a5e10b3edea882c61d7148bbc1f4`. No duplicate UP body is added.

The other memory-policy path is distinct: `__vm_enough_memory` uses `percpu_counter_read_positive`. This package does not substitute a sum into that admission path or install a call into either Linux helper.

## Ordinary snapshot ABI

Both new exports have the same `readbuf, mutbuf -> u32` shape, four machine argument words, and unchanged `read, write, trap` effects (mask 14).

| Input offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 8 | Complete little-endian bits of the captured global signed 64-bit value |
| `8 + 8*i`, for `0 <= i < N` | 8 each | Little-endian carrier whose low 32 bits encode the captured signed 32-bit local value |

The input length must be `L = 8 + 8*N`, with `N >= 0`. The output length must be exactly 8. There is no count field, separate limit, guessed CPU maximum, or component-specific list bound. The finite, fully backed view length determines the number of local carriers.

This uses the same low 32 carrier convention as the original fold component. High 32 carrier bits do not affect the numeric result and do not need to be a sign extension. They are still part of the input view and are read in full. The packet is not the C layout of `struct percpu_counter` or a live array of `s32` objects.

Private status 0 means the shape was admitted and all 8 output bytes were written. Private status 1 means the shape was refused; no input payload byte was loaded and no output byte was stored. These statuses are not Linux errno values or the original C `s64` return ABI. The numeric return projection is in the output record.

The output is disjoint from every other live argument under the original released view contract. The component does not add a runtime alias check, return a view, retain a pointer, or create a subview.

## Numeric relation

For local carrier `x`, define `low = x mod 2^32`. Its contribution is `low` when `low < 2^31`, otherwise `low - 2^32`. The HIA reuses the original fold's wrap casts through `u32` and its subtraction of `2^32` on the negative branch.

Starting with the global bit pattern, each contribution is added modulo `2^64`. The ordinary export writes the final bits unchanged. The positive export writes zero if the final unsigned bit pattern is at least `2^63`; otherwise it writes those same bits.

For example, a captured global of minus 2 followed by a local of 5 produces 3. Clamping the negative global before the fold would produce a different answer and is not implemented. `INT32_MIN` is sign extended without an absolute-value operation. A final `S64_MIN` pattern remains unchanged in the ordinary result and becomes zero in the SMP-positive result.

**The relation to original C arithmetic is conditional.** When every signed 64-bit intermediate addition in the original C loop is representable, the HIA encoding equals that original sum, and its final clamp equals the SMP-positive wrapper. The HIA also defines modulo results outside that domain. This package does not prove that arbitrary signed C overflow in the actual Linux build has those semantics. That build-level equivalence remains OPEN; no original compiler flags are changed.

On the fixed ELF64 x86-64 LP64 target, `vm_memory_committed` converts the selected `s64` result to `unsigned long`, retaining the final 64 bits. The UP negative case therefore retains its bits at that boundary. No 32-bit unsigned-long equivalence is claimed.

## Capture and access ordering

Shape checks observe only the two root lengths. An admitted call reads the global carrier and then every local carrier, bytewise in increasing address order. The private accumulator accepts only a read-only root. It completes before the public function can call the output writer, so **all `L` input bytes precede the first of the 8 output stores**.

At outer-loop iteration `k`, the offset is `8 + 8*k` and the accumulator contains exactly the first `k` local contributions. When the loop body is taken, the admitted8-byte alignment gives `offset <= L-8`. The original reader's positions `offset..offset+7` stay within the input, and `offset+8 <= L` prevents offset wrap. After `N` iterations the offset is exactly `L`.

The original byte helpers are copied as one exact2,403-byte suffix from both the frozen fold and read components. Their shift counts remain 0,8,...,56. The trap effects remain declared. This source-level extent argument assumes fully backed stable views; it does not authorize an invalid pointer or establish machine-code safety.

An empty local list has the numeric empty-fold result. Acceptance of that packet does not establish that an actual SMP machine has an empty selected CPU set.

## What a real producer still owes

A future producer must capture the values and order actually observed by the pinned global-plus-local loop, with its real CPU membership and lock/IRQ protocol. In particular it must preserve dying-CPU contributions and avoid counting a CPU twice. This snapshot has no CPU IDs or masks and cannot detect omission, duplication, reordered ownership, stale lifetime, or fabricated input.

The C loop uses ordinary `*pcount` reads. Neither that text nor this HIA packet establishes a simultaneous atomic snapshot across CPUs. The implementation does not execute `READ_ONCE`, acquire a lock, disable interrupts, manage hotplug, authenticate a producer, reset a local counter, or publish a live counter.

No source-model fixture, numeric word, or success status establishes those authorities. Real capture, ownership/lifetime, the original call site, and runtime integration remain separate obligations.

## Source and compiler boundaries

At observed integration commit `a5e48cb06b4f6a645dfd78cc24f6cbca72f00c90`, the `src` directory contained 437 HIA files. The saved directory inventory and complete reads of the existing counter/commit-policy family distinguish this missing local-list fold from the already implemented read, one-local fold, add-batch plan/retry, batch-size, and memory-policy components.

The new source has 5 functions, 22 blocks, 78 typed value statements, 1 unit store statement, 22 terminators, and 6 local call sites. Those are literal text counts, not a HIA validator report. Function signatures use at most 4 machine argument words; the largest block state uses 6. The fixed profile's six-word function limit, effects, alias contract, and 128/1536/8192 source limits are unchanged.

The expected closed object metadata is `HIALVW01`, two 320-byte export records after a 32-byte header: 672 bytes total, parameters `[6,7]`, result type 3, effects 14, contract 1, zero imports and external relocations. No object has been produced or inspected for this component.

The original 2,403-byte helper suffix has Git identity `a76ee506fa20680abca61603ea6e494c3ba31e10`. The source relation carries the complete new prefix, exact helper composition, all per-function byte hashes, original C fragments, loop derivation, and fixed original input identities. The package contains no new interpreter, validator, author execution, model result, compiler result, CI run, or runtime qualification. Full Linux acceptance remains HOLD.
