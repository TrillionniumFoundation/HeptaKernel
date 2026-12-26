# Live callback inputs in HIA

The optional `--ingress-compiler` switch for the disk-init builder takes
the ingress compiler produced by `--with-ingresscall`. Keep the existing
`--callback-compiler`, `--framecall-compiler`, `--core-compiler` and
`--frame-observe` selections. The original observed frame object is
reproduced before replacing it. Without the switch its behavior is unchanged.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/ingress-tools \
  --with-framecall --with-ingresscall
python3 -I -S -B tests/test_disk_init_callback_frame.py \
  --callback-compiler "$DISJOINT" --core-compiler "$CORE" --frame-observe \
  --framecall-compiler build/ingress-tools/framecall/compiler-rebuilt-2 \
  --ingress-compiler build/ingress-tools/ingresscall/compiler-rebuilt-2
```

## Transport

Contract 23 uses section `.hia.iabi` and magic `HIAIGW01`. The sole
admitted export signature has three mutable views and two unsigned
64-bit scalars. The caller pushes the pre-spill RSP and incoming RDI.
After the normal saved-register prefix these add 16 bytes to the 224-byte
checkpoint. HIA verifies both scalars and all three extents before writing
the frame and stack observations. The earlier assembly stores are removed.
The existing observer still publishes phase, count and the recovery slot.
Usercopy, dispatch and terminal status decisions retain their providers.

The stack checker binds both pushes and the exact two loads above RBP.
The caller releases 16 bytes before deciding whether to resume, exit or
stop. Both the fail-stop path and callback epilogue use the restored
checkpoint. CPU replay checks the new caller depth, the original scalar
values at the observer and the physical record on return.

## Results

All 17 compiler profiles passed 119 native rebuild steps and offline
verification. Host probes passed 514 ingress cases, 480 observed-frame
cases and 475 original frame cases. The 120-object [shared stop](disk-init-faultcall.md)
profile retains 169 external native edges and three direct assembly calls.
The callback and syscall bounds fell from 57,904 to 57,536 bytes, including
the new stack words. Boot and fault bounds remain 20,432 and 4,016 bytes.
A first Q35 trace with a repeated translation block was rejected. A fresh
PC/Q35 run passed all 20 boots, 804 calls on replay and 3,545 rejection
checks. The preceding profile also passed replay and controls.
Full Linux acceptance remains on hold.
