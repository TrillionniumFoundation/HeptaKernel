# Ordinary default-layout exec vector/stack evidence

This package records a new HIA prerequisite for default exec integration.
It does not change the current default syscall route or publish a live image.

The qualified native object has one ordinary ABI record and no imports or
external relocations. Its complete linked text and metadata were checked.
The measured export stack is 6872 bytes;
the retained three-times-plus-reserve policy requires
24736 of 65536 standalone bytes.
A future runtime callback-stack proof remains required.

Actual native calls: 123, comprising 71 successes, eight E2BIG, 26 EFAULT and
18 EINVAL returns. Two separately recompiled controls returned zero with
incorrect output and were rejected. Saved replay re-derived all 125 complete
guarded-buffer records and executed no additional calls.

The capsule contains native-build/, native-observations/ and saved-replay/.
Its 603 files (7630382 uncompressed bytes)
were each compared in full after compression. The manifest records every
member's size and SHA-256.

External original qualified compiler/toolchain dependencies are explicit in
native-build.json and are not bundled. Recorded absolute paths are preserved;
this capsule is not claimed to be independently relocatable.

See docs/disk-init-production-exec-vectors-v1.md for the contract and commands.
default_runtime_adopted=false, guest_executions=0, actual_image_replacements=0
and Linux acceptance remains HOLD.
