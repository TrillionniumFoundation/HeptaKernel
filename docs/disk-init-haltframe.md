# HIA terminal callback

Use `--haltframe-compiler` in place of `--framepair-compiler` in the
[direct frame](disk-init-direct-frame.md) configuration. Keep
`--direct-frame`, `--frame-observe`, `--boot-records`, the original
frame compiler and the callback providers.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-bootpair --with-framepair --with-haltframe
python3 -I -S -B tests/test_disk_init_callback_frame.py \
  --framecall-compiler "$FRAMECALL" --core-compiler "$CORE" \
  --callback-compiler "$CALLBACK" --frame-observe --direct-frame \
  --haltframe-compiler "$OUTPUT/haltframe/compiler-rebuilt-2"
```

## Terminal and ordinary actions

After the existing completion provider returns, the HIA owner
compares its full-width action with 16. Only an exact match reaches
`trap halt`. The compiler checks both privilege and trap effects and
limits this instruction to the public entry. It emits CLI, HLT and a
back edge to HLT. All other trap codes retain their original handling.
The former assembly comparison, exit branch and halt loop are absent.

The observer's refusal of 16 is converted to the original protocol
error before the bridge. Ordinary results retain the frame or
diagnostic in RAX and the full action in RDX. The assembly caller
still tests RDX and directs refusal to the shared failure path.
Contract 29 in `.hia.4abi` binds the export and three imports.

The private entry reuses 32 slots across block boundaries with the
same collision check as the boot compiler. The export uses 160 bytes
and the private frame uses 640 bytes including their calls. The new
combined syscall and callback bound is 56,944 bytes, down by 512.
The boot and fault bounds remain 18,400 and 4,000 bytes.

## Verification

The host exercised 507 checks including ordinary returns, observer
refusals, malformed roots, signature errors and the slot limit.
The two earlier paired configurations passed 527 and 526 checks.
Only the guests execute the privileged terminator. Both linked images
are checked against the exact compiler object and relocated providers.

PC and Q35 passed 20 fresh boots and saved replay with 1,344 native
calls, two resumed calls and four terminal exits. CPU traces distinguish
the native decision, the return to the wrapper and the terminal branch.
QMP reads the live action, constant, predicate and stopped RIP. Stack
analysis follows the wakeup jump and requires the same live frame.

All 44 negative test groups passed with 12,071 rejection checks.
Replay of the previous boot-pair image also passed all 20 cases and
11,921 rejection checks.

The admission results cover this disk-init candidate. The default
profile and original evidence remain unchanged. Full Linux acceptance
remains on hold.
