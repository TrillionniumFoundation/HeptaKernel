# Terminal HIA boot continuation

Enable `--boottail-compiler` in place of `--bootpair-compiler` with
`--haltstop-compiler` on the disk-init boot observation candidate.
The original boot, paired boot and paired boot with a terminal stop
remain available. The default kernel profile is unchanged.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-bootpair --with-haltstop --with-boottail
python3 -I -S -B tests/test_disk_init_boot_tail.py \
  --boottail-compiler "$OUTPUT/boottail/compiler-rebuilt-2"
```

## Contract 31

The HIA source declares a zero-result stop import and the continuation
`tailto native_disk_init_stop_start`. The compiler requires that exact
privileged signature at import index three. It rejects ordinary calls
to the continuation. The startup, entry and image operations retain
three normal CALL relocations in the boot object. A fourth relocation
at 0x15a1 resolves the JMP to the stop export. Both ELF images must
match the locked object after relocation, including every byte of
the wrapper and its dedicated `.hia.6abi` metadata.

After long-mode setup, assembly loads RDI with the boot view table
and jumps into HIA with RSP at the aligned boot stack top. The export
saves RBP, reserves 200 bytes, and retains the stop vector pointer
just above the result slots. Sixteen boot words and five callback
words precede the stop vector. The private body still runs at the
original depth with a 416-byte frame. Successful user handoff does
not return. On refusal the wrapper loads the status and tag, disables
interrupts, restores the stop pointer in RDI, unwinds the private
frame and transfers directly to the HIA stop export. Neither outer
jump introduces a return word or a continuation in assembly.

## Verification

The compiler rebuild and receipt replay covered 35 stages. The host
test refused 41 invalid sources. The 120-object image has 169 external
native calls, one external native tail jump, and one remaining assembly
CALL to the callback frame. The stack maxima are 18,400 bytes for boot,
3,984 for fault and 56,944 for each syscall and callback proof.

The PC and Q35 campaign passed 20 fresh boots and replay. It recorded
1,298 native calls, 20 boot transfers, 14 direct boot-to-stop jumps,
two fault-to-stop transfers, 16 private stop jumps and four process
halts. QMP also checked the retained stop pointer on user handoff.
The 46 control groups ran 12,142 rejection checks. The preceding
haltstop configuration passed replay and 12,104 negative checks.
Full Linux acceptance remains on hold.
