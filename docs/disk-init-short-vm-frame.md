# Short VM-view dispatcher

Build the compiler from the locked Hepta sources and the kernel TLB
producer. This recreates the original VM-view compiler first, then the
two short modes in a separate compiler. Both use the original contract 3
and exact signatures for the two privileged VM imports.

```sh
python3 -I -S -B tools/rebuild_disk_init_short_vm_views.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output "$OUT/vm"
python3 -I -S -B tools/rebuild_disk_init_short_vm_views.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL" --output "$OUT/vm" --verify-only
python3 -I -S -B tests/test_disk_init_short_vm_frame.py \
  --build "$PARENT" --compiler "$OUT/vm/compiler-rebuilt-2"
```

Use a compatibility build with the block12 PMM and block14 ownership
providers as the parent. Add
`--short-vm-views-compiler "$OUT/vm/compiler-rebuilt-2"` to the
anonymous stack build to select the new dispatcher.

The build reproduces slot 63, then verifies 13,497 instructions in the
short addressing pass. The direct edge pass removes 696 temporary
stores and their matching loads across 136 disjoint block transfers.
Text shrinks from 86,828 to 68,409 bytes. All three objects carry the
same ten VM ABI records. Both guest images retain all seven imports and
eleven resolved calls. The anonymous stack provider is matched to the
selected VM initializer. Guest replay checks both return addresses after
the ownership checks.

The host test links the selected anonymous mapping, shadow page, PMM
and ownership objects. HIA test doubles check argument lengths and
supply success and refusal results for the two privileged terminals.
An ordinary bridge double identifies frame routing. No real privileged
terminal executes in the host test. Full Linux acceptance remains HOLD.
