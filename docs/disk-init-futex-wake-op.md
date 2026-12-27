# Private futex WAKE_OP arithmetic

The [HIA evaluator](../src/disk_init_futex_wake_op_v1.inc.hepta)
takes the original 32-bit value of the second futex and an encoded
operation. It has no memory operands. The kernel can use the result
to decide which value to store and whether the second wake is due.

The Linux v7.3.4 reference for this bounded step is the pinned
[operation table](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/futex.h),
[x86 update](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/futex.h#L48-L72)
and [decoder](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/futex/waitwake.c#L229-L271).
SET, ADD, OR, ANDN and XOR operate on 32 bits. Both immediate
fields are signed 12-bit values. The optional shift uses the low
five bits as a shift count, including the Linux compatibility
behavior for counts outside 0 through 31. All six comparisons
test the signed **old** value. The HIA function biases both
comparison operands by bit 31 modulo 2³² to use unsigned order.

## Internal result

The low word contains the proposed result. The high word is an
internal status used by this component.

| High word | Meaning |
| ---: | --- |
| 0 | Out-of-width input or unknown opcode. No result. |
| 1 | Valid update with a false comparison. |
| 2 | Valid update with a true comparison. |
| 3 | Valid opcode with an unknown comparison. |

The final case retains the computed low word because the reference
updates the second word before decoding the comparison. A caller
must handle this error separately. The evaluator performs no store,
queue transition, user memory access or cross-CPU synchronization.

## Reproduction

Run from the repository root with the pinned kernel-tlb compiler.

```sh
python3 -IB tests/test_disk_init_futex_wake_op.py --compiler "$KERNEL_TLB"
```

The [host test](../tests/test_disk_init_futex_wake_op.py) checks
two independent compilations and runs the native function against
a Python signed-integer model. It covers all 256 operation and
comparison tag combinations, each 12-bit operand value, signed
boundaries, shift wrapping, out-of-width inputs and a deterministic
random stream. The 303,120 inputs produced 51,270 false comparisons,
51,154 true comparisons, 102,360 unsupported comparisons after a
valid calculation and 98,336 rejected inputs or opcodes. This
arithmetic test grants no guest execution or Linux acceptance.
