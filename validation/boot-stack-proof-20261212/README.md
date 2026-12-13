# Synchronous boot-stack proof checkpoint

This checkpoint introduces a fail-closed checker for the exact loaded boot
machine code. It does not change the default stack allocation or qualify a
kernel boot. The reviewed input is the 77-object owned-metadata image with
SHA-256 `0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298`.

The [independent controls](report.json) pass 46 rejecting cases and four
independently calculated positive cases. The [complete image proof](image-proof.json)
finds a maximum synchronous boot-stack depth of 20,032 bytes, including native
frames, direct-call return addresses, stack probes and manual fail-stop
alignment. The policy requires three times that bound plus a 4,096-byte
reserve: 64,192 bytes. A proposed 65,536-byte allocation satisfies this rule;
actual adoption requires a separately built image and guest regressions.

The checker follows actual reachable direct calls and control-flow edges,
requires exact stack/frame-pointer state at merges, and refuses recursion,
indirect control transfers, unmodeled instructions, unknown stack changes,
local-frame violations and an insufficient margin. Both ELF encodings,
loaded native text identities and entry points are bound. The exact user-entry
object has one admitted external caller, whose fixed resident frame argument
cannot be bypassed by another branch.

Review corrected two proof gaps before this checkpoint: exposing the saved
frame-pointer slot to implicit writes after moving RSP, and an additional
unbound call or branch into the user-entry handoff. Changed-image controls
cover those cases, oversized frames, a changed handoff, divergent ELF images,
stale object hashes and insufficient margin.

The proof has explicit entry assumptions. No exception or NMI may occur before
completed descriptor activation; a preactivation UD2 violates this condition.
Post-activation traps, syscall and IRQ service use separate stacks whose
capacity is outside this proof. Stable admitted HIA memory/loan contracts,
exclusive ownership and the existing no-nested-entry contract remain required.
This proves synchronous allocation/depth for the exact image, not arbitrary
memory safety, compiler correctness, asynchronous safety or full Linux behavior.
Full Linux acceptance remains HOLD; this receipt contains zero guest runs.

For an already independently verified runtime report:

```sh
python3 -B tools/check_disk_init_boot_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --candidate-bytes 65536 --output build/boot-stack-candidate-proof.json
python3 -B tests/test_disk_init_boot_stack.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/boot-stack-controls
```

The source-bound runtime verifier must first validate the report and native
objects. The standalone proof intentionally relies on those admitted memory
and ABI contracts; it is not a replacement for the runtime verifier.
