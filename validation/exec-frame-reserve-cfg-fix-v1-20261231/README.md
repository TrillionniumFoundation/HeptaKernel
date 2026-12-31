# Six-frame owner CFG correction

The original owner `b5a003f435f28cd14598bcb34ad044ce8d45efd9f67c1662b5bb988665e33cbb` passed source/data interpretation but the selected disjoint compiler refused it with exit 2 and empty stdout/stderr. The complete original two-object build attempt is retained separately; this capsule preserves every subsequent diagnostic and the final source/data regression.

## Exact correction and controls

The common error emitter generated six blocks with no control-flow path from their function entry:

| Function | Unreachable blocks removed |
| --- | --- |
| reserve | internal, nomem |
| abort | nomem |
| handoff | nomem |
| internal stage | invalid, busy |

Removing only those blocks from the original complete source produced a 49,320-byte object with exit 0 using the unchanged compiler `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. That diagnostic input has SHA-256 `eec941fed5cbb26f62f060338c31a3a2ed42ff830dd32474dd177a2385ab6923`. The source generator now emits each function's reachable error set directly.

The final generated HIA is 65,227 bytes, SHA-256 `d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80`. Its 14 original helper bodies, dynamic range operations, external import, profile, public signatures, and reachable status paths remain preserved. Its actual author check and 68 source/data cases passed, with 278 interpreted original-PMM calls. An inserted unreachable-block source control is now rejected by the regression check.

A prior prefix-copy candidate also passed 68 source/data cases but still failed compilation; it was withdrawn. Closure controls showed that unused imports independently cause compiler refusal: the original empty-check helper and new equality helper compile when their irrelevant import is removed. Their bool exports and byte-label syntax were not the root cause. All those inputs and original outputs remain available.

Fourteen diagnostic compiler invocations are retained: five compiled, nine refused. Diagnostic object bytes are retained only as compiler output; none was executed. The later full two-object link and three-entry stack qualification is a separate record and is not inferred from these subset controls.

## Complete retention and readback

`evidence.tar.xz` contains all 1,100 regular-file members, totaling 62,267,517 uncompressed file bytes. The compressed file is 261,296 bytes with SHA-256 `77e1687a5858b626178b6cef208dc59fcf56775bc1a622ad5dbb10570e277505`.

It includes complete source snapshots, all diagnostic stdin/argv/environment/timeout and stdout/stderr/exit files, both additional 68-case runs, every case's full root before/after bytes and PMM call trace, the final CFG control source, and original durable process records. No failed run was overwritten. `manifest.json` binds every member; `restore-readback.json` records the actual all-member byte/mode comparison.

Restore this capsule with:

```sh
python3 -I -S -B tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
  --archive validation/exec-frame-reserve-cfg-fix-v1-20261231/evidence.tar.xz \
  --manifest validation/exec-frame-reserve-cfg-fix-v1-20261231/manifest.json \
  --output /absolute/fresh-cfg-evidence
```

New subject executions: 0. New guest executions: 0. No privileged import or compiler profile was changed. Runtime adoption, live page publication, global receipt revocation, and old-image release remain unqualified.
