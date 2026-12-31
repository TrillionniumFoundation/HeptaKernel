# Fresh 24-object static build, v2 / attempt-02

This capsule contains the complete successful static build after the earlier cloud executor lost its working directory. The previous v1 / attempt-01 remains **UNKNOWN_NOT_RESUMED**. This is a new invocation with its own original process records; no old completion or stack result is reused.

## Actual result

- Build status: **STATIC_LINKED**, builder exit **0**.
- **48** original selected-compiler invocations, two for each of **24** complete objects.
- **51** complete original process records: the 48 compilers, `nm`, `objcopy`, and sealed-input `ld`; every recorded exit is zero.
- **431** consumed source files, **804** build artifacts, **31** external rel32 calls and **32** public exports.
- Whole linked ELF: **791816 bytes**, SHA256 `16a216f604fc668e983919425fc25e75b922b3317d4a9550da57f58cc48388fb`.
- No generated subject, generated library, physical frame operation, native admission gate or guest executes. Runtime qualification and default adoption remain false.

## Complete capsule

The 12 parts reconstruct one XZ stream of **2239196 bytes**, SHA256 `661dd4b2c6d80f1a49382f10466dfa3d55b6a192f2a692cd7df20a18cfda8724`. Its **1391 regular members** contain **57606283 payload bytes**. The manifest SHA256 is `93c156970e26ecdfad9bfef0f21bb526da225c4f4ff8bae1d5edbffa0b209d76`.

The payload retains the entire `attempt-02/build`, original builder command and output, all 551 selected compiler payload files, selected-location receipts, the exact 17-field relocation proof, full original capsule restore receipts, source preflight and the new standalone stack-checker source with its original Analyzer and policy. Every compiler's stdin, stdout, stderr, arguments, environment, timeout and original exit is retained in `build/processes`; paired original object streams remain in their original object directories.

Both the single-archive and published-parts restoration paths actually completed with zero external processes, one complete XZ stream, exact member inventories and complete byte/mode readback. Their original commands and output are retained alongside `restore-readback.json`. Data transfer and restoration use bounded buffers.

## Restore without executing any generated code

Run from a checkout containing all twelve parts and the accompanying files. The output path must not already exist.

```sh
python3 -I -S -B validation/exec-joint-path-admit-static-v1-20261231/build-v2/restore.py \
  --output /tmp/HeptaKernel-joint-admission-build-v2-restored
```

The restorer pins the complete manifest, verifies the complete compressed stream and each member, rejects extra members, links and special files, and checks all restored bytes and recorded modes. It restores inert files only. It emits a sibling `.readback.json` containing the complete observed inventory.

## Separate stack obligation

The included checker source binds this exact 24-object graph and computes each of its 32 exports independently. The numerical reports and refusal controls are published in a separate proof capsule. This build capsule makes no numerical stack acceptance claim.

The relocated restored build can be read directly by the checker; the original absolute report paths are checked and mapped to the supplied evidence root. The original recorded source, compiler, stream, object, ABI and complete linked text identities remain binding.

```sh
python3 -I -S -B /tmp/HeptaKernel-joint-admission-build-v2-restored/source/tools/check_disk_init_exec_joint_path_admit_stack_v1.py \
  --evidence-root /tmp/HeptaKernel-joint-admission-build-v2-restored/attempt-02/build \
  --output /tmp/HeptaKernel-joint-admission-stack-262144 \
  --candidate-bytes 262144
```

This read-only analysis runs the host `objdump` once and never loads the linked library. It does not execute a compiler or subject. A raw depth and the unchanged `3 × raw + 4096` policy are distinct results. The 65536-byte diagnostic is not the configured syscall/IRQ capacity. A complete caller outside this graph, asynchronous exceptions/interrupts, live publication and whole-kernel acceptance retain separate obligations.

## Toolchain location evidence

The original selected receipt and its payload stay unchanged. A fresh copy has exactly 17 identified path-field substitutions and byte-equal remaining qualification fields, then passes the unchanged original `capture.qualify`. The final outcome is in `relocation-evidence/readback.json`. The receipt was written before that final readback, so its internal `PENDING_FINAL_READBACK` marker is historical and is not rewritten into a fabricated earlier PASS.
