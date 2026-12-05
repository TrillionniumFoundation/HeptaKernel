# Native HIA initial user entry

`src/x86_iret_user.hepta` uses the separately pinned kernel profile's typed
`x86.irq.iretq_user` operation to construct a five-word hardware return frame
and execute IRETQ. Its native object replaces the assembly IRETQ in the
existing RSP0 and ELF64 initial-stack fixtures when
`HEPTAKERNEL_NATIVE_IRET_USER` is selected. No instruction bytes are authored
in the HIA source or substituted after compilation.

The caller supplies RIP, CS, RFLAGS, RSP and SS, in that order. The terminal
operation validates nonzero lower-half canonical RIP/RSP, nonnull GDT user
selectors, and the supported initial-user flags before building the frame.
The original scalar ELF entry policy still runs before this operation. The
caller owns the live GDT, TSS, code and stack mappings and the supervisor
stack abandoned by this initial transition. This function cannot be used to
resume an arbitrary preempted register context.

## Validation

```sh
make test-guest-native-iret-user \
  HEPTA_COMPILER=/absolute/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  QEMU=qemu-system-x86_64
```

The campaign compiles the original source twice with an empty PATH, checks
the exact source/compiler locks, binds every original native object to the
linked image, and requires zero assembly IRET instructions in the selected
boot object. All cases execute on both QEMU PC and Q35:

- Actual CPL3 entry followed by a user exception must switch to TSS.RSP0
  with the original exact RIP/CS/RFLAGS/RSP/SS hardware observations.
- The ELF fixture reads the native HIA-generated initial stack in CPL3;
  its existing independent post-write stack-corruption control still fails.
- Six malformed input frames must trap at their exact corresponding native
  guard instructions while still in CPL0, with no observed CPL3 entry.
- Removing the actual native IRET instruction must trap at the native
  terminal sentinel. Removing the mandatory RFLAGS bit-1 guard must defeat
  the unchanged refusal oracle and be detected by actual unexpected CPL3
  entry, so a generic exception or hard-coded pass marker cannot qualify it.
- Six compiler/profile/shape violations must be rejected without emitting
  an object.

The report retains input identities, original and mutated object identities,
image bindings, commands, exact CPU exception events and serial output.
General context restoration, native exception dispatch, 32-bit mode entry,
and full Linux ABI acceptance remain separate implementation obligations.
