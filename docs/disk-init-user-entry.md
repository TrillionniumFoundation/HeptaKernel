# User-mode handoff from a prepared HIA caller

Add `--entry-compiler` to a [prepared launch](disk-init-prepare-user.md)
with the [tagged stop caller](disk-init-stop-outcome.md). It requires
`--ready-compiler` and `--stop-compiler`. Python callers use
`entry_compiler`. Without this selection the original direct assembly
handoff and its proof remain active.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/handoff \
  --with-timer --with-anon --with-launchcall --with-readycall --with-entrycall
entry=build/handoff/entrycall/compiler-rebuilt-2
ready=build/handoff/readycall/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_user_entry.py \
  --entry-compiler "$entry" --ready-compiler "$ready"
python3 -I -S -B tools/build_disk_init_boot_observe.py --output build/entry \
  --compiler "$KERNEL_TLB" --entry-compiler "$entry" --ready-compiler "$ready" \
  --stop-compiler build/handoff/bootcall/compiler-rebuilt-2 \
  --anon-context --anon-compiler build/handoff/anoncall/compiler-rebuilt-2 \
  --timer-roots --timer-compiler build/handoff/timercall/compiler-rebuilt-2 \
  --launch-compiler build/handoff/launchcall/compiler-rebuilt-2
```

## Fixed handoff

Entry-call contract 17 uses `.hia.eabi` with magic `HIAENW01`. A nonzero
preparation result propagates with all 64 bits intact. Only exact zero
permits the hardware terminal to receive the original 160-byte frame
at address `0x4c1020`. The terminal remains the archived HIA object 035.
It predates import metadata, so the checker binds its full object digest,
complete 334-byte text, export offset and register restoration through
`iretq`. The test fixture replaces this hardware terminal on the host.

The boot stack checker takes the explicit `entrycall=True` profile.
It checks the caller's two relocations, loaded metadata, address constant,
spill, load, register transfer and call site. A branch may not bypass
the argument sequence. Both paths still require the unique hardware
handoff and complete frame outside the boot stack. Any unexpected
return from the archived zero-return wrapper reaches the tagged stop
path. The proof includes all live caller frames up to the transfer.

## Verification

The full eleven-profile toolchain completed 77 native runs and offline
verification. The 542 host checks cover initialization and launch errors,
malformed extents, synthetic terminal returns and rejected privileged
imports. The combined image has 117 objects, 161 external calls and eight
direct assembly calls. Its boot upper bound is 20,256 bytes, requiring
64,864 of 65,536 bytes with the existing reserve. The fault, syscall and
callback bounds are unchanged at 4,000, 57,904 and 57,904 bytes.

The PC and Q35 campaign passed 20 fresh boots, replay of 570 calls and
1,572 negative checks. It observes the fixed frame entering the hardware
wrapper, the last kernel stack state before restoration and the first
CPL3 instruction at `0x40000100`. The check includes every general
register, RFLAGS, CR3 and EFER. It rejects any unexpected return to the
kernel handoff caller. The separate assembly handoff profile passed
its 558-call replay and controls. This covers the tested bootstrap and
single-task userspace cases. Full Linux acceptance remains on hold.
