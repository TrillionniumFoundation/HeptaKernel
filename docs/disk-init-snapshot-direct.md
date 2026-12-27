# Direct HIA virtio operations

Add `--snapshot-direct` to the staged `--snapshot-start` reader. The existing staged reader is still built and checked before the specialized object is selected. The default build and the generic block-driver source remain unchanged.

The disk reader has only three private driver calls. The compiler now receives separate HIA entrypoints for initialization, READ and poll. Each keeps the IF and DF checks, saves the PCI address port, calls the original operation and restores the port before testing the context magic and publishing status. The composer matches all three literal operations, fixed roots and lengths, and the required zero arguments. Only the READ sector is dynamic. The specialized functions are private to this sealed reader. They are unsuitable as a general block API.

```sh
python3 -I -S -B tests/test_disk_init_snapshot_direct.py \
    --build "$STAGED_SNAPSHOT" --compiler "$KERNEL_COMPILER"
```

The host model compares all effects of the original and selected calls under 1890 combinations of flags, status, magic, saved port value and sector. It also checks those effects against an independent sequence. The object check decodes all 5368 instructions and verifies all 32 unaffected functions after resolving their call targets. The reader frame drops from 2688 to 2448 bytes. The shared 1776-byte driver frame becomes independent frames of 752, 800 and 752 bytes. The restoration helper uses 832 bytes after the selected operation returns.

With block-local page publication the static boot bound drops from 15024 to 13760 bytes. The required stack drops to 45376. The PC and Q35 campaigns check the private initialization and return registers, the full read and completion counts, the last sector, queue indices, 513-byte used length, device status and board-specific saved PCI address. Polls are bounded by the original per-request limit. A short disk must show a successful initialization and zero submissions. A memory refusal leaves the full observed context prefix untouched.

This qualification covers the existing synchronous, read-only transitional virtio guest configuration. Full Linux acceptance remains on hold.
