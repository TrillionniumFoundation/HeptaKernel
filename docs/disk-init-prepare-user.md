# Prepare and launch the initial user task from HIA

Use `--ready-compiler` together with `--anon-context`, `--anon-compiler`,
`--timer-roots`, `--timer-compiler` and `--launch-compiler`. Python callers
can supply `ready_compiler`. The prior separate anonymous-stack and launch
calls remain selectable by omitting the new compiler.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/startup \
  --with-timer --with-anon --with-loader --with-snapcall --with-launchcall \
  --with-framecall --with-readycall
ready=build/startup/readycall/compiler-rebuilt-2
anon=build/startup/anoncall/compiler-rebuilt-2
timer=build/startup/timercall/compiler-rebuilt-2
launch=build/startup/launchcall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_prepare_user.py \
  --ready-compiler "$ready" --anon-compiler "$anon" \
  --timer-compiler "$timer" --launch-compiler "$launch"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/prepare \
  --compiler "$KERNEL_TLB" --ready-compiler "$ready" --anon-compiler "$anon" \
  --anon-context --timer-compiler "$timer" --timer-roots --launch-compiler "$launch"
```

## Call and memory contract

The Ready-call compiler accepts two privileged imports in this caller.
Contract 15 uses `.hia.rabi` with magic `HIARDW01`. Both imports return
64-bit status. The caller first forwards the three existing mutable
views of 69,584 bytes, 1,680 bytes and one user stack page. A nonzero
status returns directly. Only successful initialization lends the
16-byte timer state at offset 1,536 of the late view and the first
512 bytes of the early view to the launch provider. The linker supplies
the syscall callback and capture addresses in two new data words at
runtime offsets 744 and 752. The builder verifies both addresses against
the linked symbols and both loaded ELFs. Guest snapshots read them
back even in refusal cases.

The new anonymous initializer creates the context, pool and claim
subviews directly. It counts initialization attempts and saves their
status at late offsets 1,664 and 1,672. It calls the original user-stack
and context sequence only after releasing the initializer loans.
This avoids keeping a second view-construction frame live over
the VM call. The preparation bound including its return address is
19,440 bytes. The combined boot bound stays at 20,176 bytes with the
existing 65,536-byte stack and unchanged margin.

## Tests

The host suite compares the new path and the original two-call sequence
under guarded memory. Instrumented providers check call order, lengths,
root addresses, wrapped counters, whole-buffer effects and high-bit
refusals. It passed 953 checks. The toolchain rebuild passed 63 native
runs and offline verification.

The combined profile with the archived frame and user-copy providers
has 115 native objects, 157 external calls and 10 direct assembly calls.
It passed the boot, fault, syscall and callback proofs. PC and Q35
passed 20 fresh boots, 538-call replay and 1,002 negative checks.
The previous frame-observation profile passed its 532-call replay and
controls. Hardware user entry stays separate. Full Linux acceptance
remains on hold.
