# Cooperative x86-64 task switch

The isolated `hepta.hia.program.taskctx.v1` profile admits a single function
with two scalar parameters, one typed operation and a void return. Its ELF
export uses the System V calling convention. The original compiler, kernel
profile and default guest build are unchanged.

## Rebuild and check

Use the [kernel producer](../compatibility/hia-kernel-toolchain-lock.json)
and the Hepta tree at `565ee9bb13c06e6aaf748611747617379b76c4c2`. The
[later disk compiler inputs](../tools/rebuild_disk_init_compilers.py)
are a separate source revision. Run from the kernel repository root.

```sh
python3 -I -B -S tools/rebuild_hia_task_switch.py --root "$HEPTA" \
    --kernel-compiler "$K" --output "$D"
python3 -I -B -S tools/rebuild_hia_task_switch.py --root "$HEPTA" \
    --kernel-compiler "$K" --output "$D" --verify
python3 -I -B -S tests/test_hia_task_switch.py --profile "$D" --kernel-compiler "$K"
```

The [lock](../compatibility/hia-taskctx-toolchain-lock.json) pins the
44 authoring inputs, overlay, producer, generated Core HIA sources,
compiler generations, subject and emitted object. A capacity-only bridge
accommodates 10,178 instructions in the new compiler. The bridge rebuilds
itself once. The new compiler rebuilds itself twice. Each native compile
runs with an empty PATH. Three generations reproduce the same object,
reject 30 invalid input variants each and emit identical ready-set code
to the original compiler. An independent disassembly check accounts for
the entire exported body.

## Frame contract

The [HIA source](../src/x86_task_switch_v1.hepta) takes the address of a
writable slot for the outgoing stack pointer and the incoming stack
pointer value. The switch returns to each caller only when that caller's
own task resumes. The frame layout follows
[Linux inactive_task_frame](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/switch_to.h)
for x86-64.

| Byte offset | Saved value |
| --- | --- |
| 0 | R15 |
| 8 | R14 |
| 16 | R13 |
| 24 | R12 |
| 32 | RBX |
| 40 | RBP |
| 48 | Return address |

The scheduler must hold the matching ticket, serialize stack access,
supply a complete mapped frame and keep both stacks alive. A normal
suspended SP is 8 modulo 16. A pristine frame at an aligned top minus
64 bytes gives an ordinary function entry with RSP 8 modulo 16.
This low-level primitive assumes trusted kernel inputs. It has no
address-space, TLS, SIMD, shadow-stack, interrupt or preemption support.
The object checks cover a single cooperative operation. Scheduler and
whole-kernel acceptance remain open.
