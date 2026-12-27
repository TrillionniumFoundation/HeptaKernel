# Preserving a sleeping user's integer registers

The `--sleep-gpr` image assigns sleep ownership using the scheduler
ticket, independently of the user values in R13 and R15. The initial
timer handoff still uses the pair convention. HIA records the 14
words before RAX in the syscall frame at clock words 146 through
159. The wake and rearm paths compare these words with the parked
frame. After a successful switch the scheduler restores the original
R13 over its internal handoff marker. The old poll path still uses
its own counter and marker.

The leaf code sets distinct R8, R9, R12 through R15, RBX and RBP
patterns before sleeping. The saved RCX and R11 contain the hardware
return address and flags. RAX is the return value. The guest checks
the eight patterns and restores the pair markers before exiting.
The host model checks 260 full round trips and 7,540 refusals after
changing the owner or a register word in either saved copy.

## Reproduction

```sh
python3 -ISB tests/test_disk_init_nanosleep.py --sleep-gpr \
  --compiler "$KERNEL_COMPILER" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For archived replay replace the last line with
`--replay --output validation/disk-init-sleep-gpr-20261227`.
PC and Q35 ran 172 cases in total. This includes the 156 earlier
cases and 16 new register tests. Replay counted 8,722 interrupts,
6,176 switches and 33,368 rejected mutations. Linux comparisons
remain limited to the earlier 35 single cases and 577 calls in
sequences. Floating-point state, other task layouts and concurrent
sleepers remain open.
