# Complete retirement-plan validation evidence

The candidate is described in [the source and result document](../../docs/disk-init-exec-old-mm-retire-validate-v1.md).

This directory retains 31 completed owned-byte cases, two identical original-compiler results, exact ordinary ABI observations and a relocatable graph of three already observed objects. The graph has three exports and zero undefined symbols. Its full runtime and stack qualification remain separate.

The archive contains 757 members and 83,893,249 uncompressed file bytes. All 31 cases retain complete input/output buffers, ordered writes, original producer/owner observations and source controls. Independent data replay checked 93 roots and 731,209 ordered writes. The archive also includes the used original compiler, its original qualification receipt, 431 original static-reader source inputs, linker commands and the complete previously published current-MM owner capsule.

The eight ordered archive parts have whole SHA-256 `ec3236b3afdb7dfc4abe29a621d9abfc87687dcc6ab1c9bbc24c8c94f83e7910` and total size 1,455,512 bytes. The manifest binds every file and mode.

Restore to a new directory:

```sh
python3 -I -S -B validation/exec-old-mm-retire-validate-v1-20261231/restore-parts.py --directory validation/exec-old-mm-retire-validate-v1-20261231 --output /tmp/heptakernel-retire-validation
```

The wrapper checks the unchanged original restorer, each part and the complete archive, then reads back every extracted byte and mode. The separate strict archive check rejects a second XZ stream or nonzero tar tail. Restoration executes no archived compiler, source test, generated object, library or guest.

All source checks, compiler calls and case results in the archive are the actual recorded attempts. No PMM operation, physical free, hardware publication or runtime-default change is established by this data-validation increment.
