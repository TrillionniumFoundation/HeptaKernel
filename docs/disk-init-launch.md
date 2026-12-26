# HIA syscall setup and timer launch

After the user context is ready, the optional Launch-call entry starts
the existing syscall coordinator and then the existing timer terminal.
It returns the first nonzero 64-bit status. A syscall setup refusal leaves
the timer journal and runtime untouched. After a timer refusal the
journal contains the attempted count and status, and the runtime stays
unchanged. Only success publishes phase 11 and advances the entry count.

## Build and exercise the profile

Use a fresh output directory and the same pinned Hepta input and kernel
compiler as the boot profiles. The commands below assume the rebuilt
binaries are stored in `build/launch-profiles`.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" \
  --with-timer --with-launchcall --output build/launch-profiles

timer=build/launch-profiles/timercall/compiler-rebuilt-2
launch=build/launch-profiles/launchcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_launch.py \
  --timer-compiler "$timer" --launch-compiler "$launch"
```

Append `--timer-compiler "$timer" --timer-roots --launch-compiler "$launch"`
to the boot builder, specifying each option once. For Python callers the
new keyword is `launch_compiler`. Omitting it preserves the prior transport.
The launch profile requires fixed timer roots. The stack proofs select
the combined entry only for an explicit launch build. They retain the
original syscall coordinator source and ABI checks in both modes.

The caller passes two writable views, the callback address and the
capture address. HIA supplies the fixed GS descriptor, syscall stack
top and GDT addresses. Both ELF images must place all labels in their
expected sections, with exactly one assembly caller and the same
relocated HIA bytes. The new caller replaces the optional timer
handoff object at its original position. The sealed syscall provider
at 097, timer provider at 043 and timer predecessor at 098 stay intact.

## Coverage and limits

Contract 13 uses `.hia.xabi` and `HIALAW01`. The compiler allows two
privileged imports with exact names, parameter and result types and
effects. Existing privileged hardware operations stay in their providers.
The linked metadata is checked separately from ordinary native admission.

The host test uses recording stubs for 625 status and counter combinations
and 128 invalid length cases. Five malformed compiler inputs must be
rejected. Under the combined boot profile with the HIA import request
and boot block-size reader, 111 objects link with 150 external native
calls and 15 direct assembly calls. Boot, fault, syscall and callback
stack peaks are 20,176, 4,000, 56,192 and 56,192 bytes respectively.

On PC and Q35, 18 fresh boots and replay check 416 calls and 482
negative controls. The guest observes EFER at 0xd00 before syscall
setup and 0xd01 after success, with unchanged CR3, the expected
arguments and a zero status at each return. The successful exit
case enters the real syscall callback. Hardware faults during setup
and the complete Linux acceptance target remain outside this result.
