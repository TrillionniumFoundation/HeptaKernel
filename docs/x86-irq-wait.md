# Interrupt wait for HIA kernel code

The optional compiler accepts `_ = x86.irq.wait()` in the kernel-tlb
profile with privilege and trap effects. The caller enters with IF clear
and a live, unmasked interrupt source that can wake this CPU. The compiler
emits adjacent STI, HLT and CLI instructions. The instruction after STI
is protected by the interrupt shadow only if IF was initially clear.
The caller must install a valid interrupt gate, provide a stack and keep
the system able to handle pending interrupts through resumption.

The instruction returns to the caller with IF clear after normal wakeup.
It can return for an unrelated event. Recheck the condition and the clock.
The compiler does not prove device ownership, interrupt delivery, safe
nesting, scheduler admission or a particular maximum latency.

```sh
python3 -ISB tools/bootstrap_hia_irq_wait.py --root "$HEPTA" \
    --base-compiler-dir "$KERNEL_COMPILER_DIR" --output "$FRESH_DIRECTORY"
```

The lock pins the Hepta revision, overlay, native compiler, self-hosted
images and example machine text. Qualification compares the existing STI
operation to the original compiler byte for byte, checks the new operation
against the same instruction envelope and checks its wrapper's call
target after the two-byte expansion. Nine controls cover invalid programs
and refusal by the previous compiler. The default kernel compiler remains
unchanged. Hardware wakeup and deadline checks require a guest test.
