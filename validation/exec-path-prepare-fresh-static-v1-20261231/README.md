# Fresh complete 18-object static pipeline on AI395

The source checkout is commit `2f614e31a1cd92ed36ce775cb3da91bedab6a7b5`.
This is a new execution of the existing static compilation and proof pipeline on
AI395, after the earlier cloud executor lost its temporary workspace.
All build inputs, compiler payloads, output objects, link metadata, decoder
streams, command arguments, paired stdout/stderr, and exit statuses are retained.

## Actual results

| Check | Observed result |
| --- | --- |
| Owner author source check | exit 0 |
| Owner source handoff checks | 35 cases, exit 0 |
| Timeout evidence retention regression | 6 cases, exit 0 |
| Five selected original compiler profiles | restored and qualified, exit 0 |
| Full graph | 18 HIA objects, 36 compiler invocations |
| Cross-object bindings | 23 rel32 bindings and 23 public exports |
| Build/source identity | all 390 source inputs and 526 build artifacts read back |
| Maximum synchronous invocation stack | 31,984 bytes |
| Required capacity under existing margin policy | 100,048 bytes |
| 65,536-byte diagnostic capacity | MARGIN_INSUFFICIENT, exit 1 |
| 262,144-byte capacity | STATIC_STACK_PASS, exit 0 |
| Current strict CI capacity gates | both expected outcomes accepted, exit 0 |

The linked ELF is 564,744 bytes, SHA-256
`4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2`.
It is byte-identical to the original 18-object CI image. Both complete stack
reports independently bind all current build inputs and the actual linked image.
The current builder includes the separately verified timeout-evidence retention
fix; its SHA-256 is
`c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77`.

The archive includes 1,298 members, comprising 1,203 regular files and 95
directories, with 71,283,278 payload bytes. No compiler payload or actual build
output is omitted. All member bytes and modes were verified after packing.
The XZ archive is 3,580,576 bytes, SHA-256
`8e99f10261dd7525c59ac7d0672e8d143062ecb5db5a816b11c88a01f8a357fd`,
stored as 19 individually hashed Git blobs.

## Read and restore

`summary.json` gives the result and original report identities.
`pipeline-report.json` records the full pipeline outcome.
`original-evidence.index.json` binds every member and transport part.
`archive-evidence.py` is the exact packer invoked for this archive.

To restore into a new directory whose parent already exists:

```sh
python3 -I -S -B validation/exec-path-prepare-fresh-static-v1-20261231/restore.py --output /absolute/new/evidence-directory
```

The restore utility validates the pinned index, every part's byte count,
SHA-256 and Git blob identity, the single complete XZ stream, canonical tar
paths, exact member set, member bytes, modes and tar end padding before writing.
It then rereads every restored member. It executes no restored program.

## Scope

This run compiled HIA and performed static linking and read-only machine-code
analysis. It made zero new native subject calls and zero guest executions.
It did not adopt a runtime or change a default stack.
The 522,800-byte caller-owned workspace is outside the measured synchronous
stack. Future syscall entry, interrupts, faults, concurrent callers and live
physical publication require their own complete binding and ownership work.

GitHub run `52937462963` remains its original failure.
The newer GitHub run `52941764064` is a separate CI execution; its conclusion
and archive are recorded separately. This host replay does not reassign either
workflow's result. Full Linux acceptance remains HOLD.
