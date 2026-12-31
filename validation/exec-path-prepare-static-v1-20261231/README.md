# Original 18-object private exec preparation build

This package retains actual results from GitHub Actions run **52937462963**, job
**163895067428**, source commit **d603d4ef82362035030e9e1e0c90d8851acbb446**.
The original workflow failed in the stack reader after compilation and static
binding had succeeded. Its failure is preserved and is not a successful stack
qualification or a capacity refusal.

## Actual compilation and independent readback

The original build used 390 source inputs and emitted 18 HIA objects through 36
actual compiler invocations: 22 disjoint, 10 views, two kernel and two user-views
invocations. Both original stdout streams of each object are present, along with
the complete stdin, stderr, object and metadata. The original source freeze
contains 9,026 tracked files; their bytes, modes and Git blob identities were
independently verified against the retained Git index and fixed source commit.

The complete native text, metadata and 23 rel32 bindings were independently
recomputed from the retained objects and linked ELF. The ELF has 564,744 bytes
and SHA-256 `4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2`.
It exposes 23 public symbols. The readback executes only Python data parsers;
it does not rerun a compiler, load generated libraries, or run a native subject
or guest. The original selected qualification receipt and every selected
compiler payload were also checked against their original Git-bound capsules.

## Original failed stack attempt

The 65,536-byte candidate reached the original reader's padding classifier and
failed with `ValueError('Non-padding instruction outside objects')`. Its complete
objdump output, linked text, report, source snapshots and original command
streams are retained. The 262,144-byte candidate did **not** execute in this run.
Any corrected static replay belongs to a separate result and cannot rewrite
this original failure.

## Exactly what is retained

The original ZIP is 64,320,229 bytes with SHA-256
`6fe47738bdcf7759f1b410e79771acbd520203a24a0cafd1ead9d07e6197dbd2`.
Its XZ archive is 61,967,164 bytes with SHA-256
`9d516fa8cd17c05ebc4f03ee595bdeed86f4257db20702bff820a4417ea663bd`.
All **11,239 original members**, including 10,161 files containing 301,072,656
bytes, were retrieved and restored with full byte and mode verification.

This smaller, selected archive has **668 members**. It includes **647 original
CI members**, all build and failed-stack subtrees, every original command and
resource stream, full source-freeze context, the new selected-compiler
qualification receipt, the original archive index and job log, and independent
readback inputs and results. It is **not** the complete original CI archive.
The 10,592 omitted original members are individually listed in
`transport/excluded-original-members.json`. Every omitted file is bound either
to its fixed source-commit Git blob or to a precise member of an existing
Git-bound compiler capsule. Repeated compiler payloads and unrelated checkout
files are omitted; actual compile inputs and failed diagnostic streams are not.

The first independent readback assumed all capsule members carried individual
Git blob IDs. That assumption failed for members whose authority is their
Git-bound archive. Its original script, error, report and streams are retained.
The corrected reader additionally verifies those exact capsule members and
passes; it does not relax any object, source, compiler or linked-byte check.

## Restore without executing the subjects

Keep `restore.py`, the index, and all seven numbered parts together. Use a fresh
output directory outside this package:

```sh
python3 -I -S -B validation/exec-path-prepare-static-v1-20261231/restore.py --output /tmp/owned-exec-prepare-original
```

The restorer verifies each part, the fixed combined archive digest, one complete
XZ stream, and every member's bytes and mode. It executes none of the restored
files. The original build is under `ci/build`, the failure is under
`ci/stack-65536`, and the original checker and policy are under `ci/sources`.
Re-running the full checkout/capsule readback additionally requires restoring
the omitted, explicitly pinned Git inputs; the selected build and failed-stack
evidence itself is complete.

The joined entry still has no default runtime adoption or live exec
qualification. Static linkage does not establish callback ownership, failure
atomicity of a live image change, asynchronous stack safety, native subject
execution, guest execution or full Linux compatibility.
