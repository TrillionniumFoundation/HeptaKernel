# Report an unexpected user-entry return through the HIA stop path

The optional `--stop-compiler` replaces the stop coordinator at object
091. The build first reproduces the archived object and preserves it as
`stop-start.original.o`. The selected coordinator has a new fourth
argument in R9. The assembly supplies zero at the fatal entry, or one if
the user-entry call returns to its caller. Both paths disable interrupts
before the shared stop call. The builder checks both tag assignments,
the branch and full argument transport, the Boot-call records and the
absence of native imports of the changed entry.

A zero tag preserves the complete fatal status and phase. A one tag
publishes phase 14 and status 1. Invalid sizes or tags return −22 before
accessing either view. The selected owner retains the existing status,
count and result publications and calls the pinned reporter at object
041. The original 091 remains the default outside this selection.

## Reproduction

Use the variables in [the exec result checks](disk-init-exec-result.md).

```sh
python3 -I -S -B tests/test_disk_init_stop_outcome.py --stop-compiler "$BOOTCALL"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$KERNEL" --descriptor-compiler "$BOOTCALL" \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" \
  --resource-phase --timer-compiler "$TIMER" --snapshot-compiler "$KERNEL" \
  --anon-compiler "$ANON" --capture-compiler "$DISJOINT" \
  --exec-compiler "$DISJOINT" --stop-compiler "$BOOTCALL" --output build/stop
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/stop --output build/stop-guests --qemu "$QEMU" --resource-refusals
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/stop --output build/stop-guests --qemu "$QEMU" --resource-refusals --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/stop --output build/stop-guests
```

## Evidence and limits

With all five observations handled at their destination, the builder
omits the standalone observer from the link. Omitting `--compiler` from
this combination skips the standalone compiler probe and produces the
same ELF32 and ELF64 images. The original frame configuration contains
109 native objects, 144 external native calls and 20 direct assembly
calls. The boot budget stays at 64,912 of 65,536 bytes. The fault path
uses 4,000 bytes and requires 16,096 of 16,384 bytes including reserves.
The syscall and callback proofs also pass.

The host fixture checks both tags, every bit of the two lengths, invalid
tags and full reporter snapshots in 638 cases. The 16-boot PC and Q35
campaign checks 302 calls and 184 negative controls. Every refusal must
call the reporter with the expected phase and diagnostic and return
exactly once. A normal process exit must skip the reporter. The UD2
case verifies the separate fault stack. The host fixture exercises the
unexpected-return branch. The guest campaign requires that this branch
remain unexecuted because the real user-entry terminal performs IRET.
The default image and full Linux acceptance gates remain unchanged.
