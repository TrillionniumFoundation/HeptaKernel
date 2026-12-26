# One pending pipe read across two CPL3 tasks

The live fork guest gives the parent a read end and the child a write end.
Both still have private stacks and data at identical virtual addresses.
The parent issues an empty eight-byte read on a blocking pipe after 62 IRQ0
interrupts. The HIA dispatch saves the syscall frame and parks its current
generation before changing CR3 to the child.

The same kernel object runs two user programs. In the first program the
child publishes an eight-byte value. The write wakes the pending reader
before the writer exits. Exit checks the runnable generation and leaves
the existing wake intact. In the second program the child exits without
writing. Removing its last writer supplies the wake. The parent retries the
read only after regaining its own CR3, then consumes the already published
exit status through wait4. A second read observes EOF. A second wait gets
ECHILD. Both paths check the stored wake cause, both sides of the task
transition, the return register, user memory and every syscall record.

Run both variants with the gate objects produced by the syscall build.

```bash
for variant in read eof
do
    args=()
    if [ "$variant" = eof ]
    then
        args+=(--eof)
    fi
    python3 -ISB tests/test_x86_process_read.py "${args[@]}" \
        --compiler "$COMPILER" --gate "$GATES/irq-switch.o" \
        --entry "$GATES/user-frame.o" --syscall "$GATES/syscall-capture.o" \
        --qemu "$QEMU" --output "validation/x86-process-$variant-20261226" --replay
done
```

For a fresh run omit `--replay` and supply a new output directory.
Each variant has 24 successful PC/Q35 boots over three virtual clock rates
and four rejection boots. The checks include a separate Linux fork and
blocking pipe comparison for the externally visible results. Linux
scheduling order can differ from the deterministic guest order.

The scope is a single CPU with one outstanding parent read, one fixed
eight-byte cell, fixed descriptor numbers and one child. The writer
continues until exit before the parent runs again. Arbitrary lengths,
full-pipe writer suspension, signal interruption, descriptor duplication,
multiple waiters and general process allocation remain open. This is a
separate process guest. The disk-init image has its own acceptance tests.
