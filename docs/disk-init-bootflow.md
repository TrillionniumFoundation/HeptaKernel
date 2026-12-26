# HIA startup through first user entry

The optional `--bootflow-compiler` joins early admission, image preparation
and initial user dispatch. Use the [compact parser and ownership providers](disk-init-compact14-providers.md)
along with compact12, early, image and entry compilers. Choose either the
eight-view bootflow or the [seven-view pipeline](disk-init-pipeline.md).
Both switches are off by default.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA" --kernel-compiler "$KERNEL_TLB" --output build/flow-tools \
  --with-bootflow --with-earlycall --with-imagecall --with-entrycall
flow=build/flow-tools/bootflow/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_bootflow.py \
  --bootflow-compiler "$flow" --entry-compiler build/flow-tools/entrycall/compiler-rebuilt-2 \
  --early-compiler build/flow-tools/earlycall/compiler-rebuilt-2 \
  --image-compiler build/flow-tools/imagecall/compiler-rebuilt-2
```

## Boot memory and handoff

The isolated compiler uses contract 21 with magic `HIABFW01` and section
`.hia.wabi`. The three register views cover the low and high boot inputs
and writable storage below the boot stack. Five additional views occupy
80 bytes on the caller's stack. They convey the 67,256-byte region from
the user context through image storage, the device control block, the
disk, the loader aliases and the physical allocator window.

Early startup borrows the journal at offset 1,120. A private image
helper uses the late area from offset 464 and releases its loans before
the handoff. A nonzero result propagates unchanged. The HIA owner reads
the full-width stack address from the first user claim and checks its
alignment and offset in the bounded window `[0xc01000, 0x4000000)`.
Only success allows it to borrow one 4,096-byte page and call the existing
user-entry provider. Preparation, privileged launch and the final user
transition retain their previous HIA providers. A successful transition
never returns to this caller.

## Verification

The 15-profile compiler rebuild ran 105 native stages and passed offline
verification. Host tests linked all three HIA coordinators to six terminal
probes. They passed 36,869 checks including 355 rejected source mutations
and 2,100 page selection cases. The linked-object checks bind all three
calls, their argument registers and incoming stack slots. The stack proof
tracks the exact private caller depths and the existing terminal transfer.
The CPU trace compares the computed page offset with the physical claim
and the page passed to the stack initializer.

The 120-object profile has 168 external native edges and four direct
assembly calls. Boot reaches 20,432 bytes and requires 65,392 of the
configured 65,536 bytes. Fault, syscall and callback bounds remain
4,000, 57,904 and 57,904 bytes. PC and Q35 passed 20 fresh boots,
804 replayed calls and 3,459 negative controls. The previous 782-call
profile also passed replay and controls. Full Linux acceptance remains
on hold.
