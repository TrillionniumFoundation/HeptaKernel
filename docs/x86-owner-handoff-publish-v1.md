# Publishing the pending handoff in HIA

The opt-in RF IRQ guest composes the [deferred observer](x86-owner-deferred-observe-v1.md)
with a second native HIA object. This replaces the assembly after the two
diagnostic stores of the original f26 result up to the timer EOI setup.
The caller preserves that raw result even on a zero after partial mutation.
The new HIA function owns the guards, epoch check, both completion counts
and the transition from phase 2 to phase 3 (PENDING).

The five inputs are the registration low guard, task0 frame slot address,
raw f26 result and two actual frame labels. The last three are compared as
integers. The first two designate writable caller-owned memory. Their
184-byte and 200-byte ranges must be aligned, in the low 1 GiB and ordered
as in the caller. Linked offsets are checked against the assembled BSS.

The gate binds the four guards, held token and epoch 3, phase 2, both raw
diagnostic copies and the correct selected frame under the prior generation
parity. The full active generation must equal prior + 1 and both local counts
must still equal prior. Prior above 2^64 - 3 is refused. Unlike the previous
unconditional counter increments, a repeated call or stale count is refused.
The HIA program updates the switch count, publication count and phase using
three exact compare-and-exchanges in that order. Only success returns the
selected frame for the EOI path. Zero enters permanent quarantine.

These three writes are individually atomic. A late failed CAS can leave
earlier writes visible. There is no rollback or retry. The fixed BSP must
retain exclusive access and stable mappings through the callback and return.
The equality observations themselves are writable CAS operations. The
PENDING latch provides no permission to release or reclaim a stack.

## Reproduce

Use the same compiler and QEMU as the deferred-observer test. Each build
uses a new output directory. Saved readback uses the original directory.

~~~sh
python3 tests/test_x86_owner_handoff_publish.py \
  --compiler "$HIA_COMPILER" --output build/handoff-host
python3 tests/test_x86_owner_handoff_publish_qemu.py \
  --compiler "$HIA_COMPILER" --qemu "$QEMU" --output build/handoff-irq
python3 tests/test_x86_owner_handoff_publish_qemu.py \
  --verify --qemu "$QEMU" --output build/handoff-irq
~~~

The host run checked eight publications followed by eight successful HIA
observations and 6,707 refusals. Cases include the full-width generation
boundaries, all bits of thirteen input fields, replay, wrong selected
frames and invalid spans. The test compares an entire mapped page before
and after each mapped case. It does not inject interleaving writers.

The complete ELF32 image SHA-256 was
`555d754c8a82e022e32a15e4d99053dd3de131700b3a906d28b5bc6e393fe345`.
The test verified all six native providers and required the publication
entry and return between f26 and EOI on every hardware IRQ. The full
selected pointer reached both the native return and R13 at EOI entry.

| Board | IRQs and publications | Later IRQ recaptures | Stopped generations |
| --- | ---: | ---: | --- |
| PC | 51 | 50 | 41, 51 |
| Q35 | 80 | 79 | 68, 80 |

Separate saved replay passed for both boards, including the two image and
two BSS dumps on each. Counts vary with timing. The local publication stack
path uses 3,712 bytes including three saved RBP and return pairs. It runs
sequentially with the observer and f26. Complete image stack qualification,
terminal release, nesting, SMP exclusion and default boot adoption remain
open. Raw observations are generated in the requested local output folder.
