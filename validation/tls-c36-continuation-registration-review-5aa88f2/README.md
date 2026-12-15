# TLS continuation registration and four-job review

The exact workflow at `5aa88f2e7bc62535a4417d01729c9884495e2412` is registered and active. A push run already exists:

- Workflow: **454968060**, `.github/workflows/native-hia-tls-owner-static-continuation.yml`.
- Check suite: **133872749165**, head `5aa88f2e7bc62535a4417d01729c9884495e2412`.
- Run: **49524672174**, event **push**, attempt **1**, observed **queued**.
- First job: **152472998213**, **bindings**, observed **queued**, no steps, runner ID **0**.

The original API observations are preserved without rewriting their fields. This was one observation batch, followed by a direct run/jobs read from the check-run URL; no repeated polling occurred.

## Why the earlier empty list was insufficient

The exact head-plus-branch run list still returned zero at the same observation. Nevertheless, the check run supplied the run URL, and both direct run and jobs endpoints returned that run successfully. The individual workflow endpoint also returned **active**. The cause of that list discrepancy is unestablished; this report does not turn it into a quota, permissions, runner-capacity or backend diagnosis.

The previous evidence at `ae3d9b5d35a061e9d55fbd330d7ca870d87193ce` remains historical evidence for the old `1abe` observation. The new suite records the actual `1abe → 5aa88f2` push. Registration is confirmed for this new push; complete execution is not.

## Complete source review

The 35,654-byte workflow was read in full and is byte-identical to the previously published version. Its source identity is SHA-256 `3916abbec5733f6a002fb98d4025f263af4e7c8b4b0d710ecc907fa9ec66cbbe`, Git blob `21924e4819c4f5cc766b83ae77cc354eaa824096`.

The dependency chain is:

| Job | Required predecessor | Artifact/manifest source |
| --- | --- | --- |
| bindings | none | Fixed original archive and source bindings |
| verify-building | bindings | bindings checkpoint ID and manifest SHA |
| verify-manifest | verify-building | verify-building checkpoint ID and manifest SHA |
| final-readback | verify-manifest | verify-manifest checkpoint ID and manifest SHA |

Each consumer names its direct predecessor. Job-local step IDs are valid and unique. The exact four phase names match the continuation CLI. Checkpoint IDs come from the declared upload-artifact output; the runner writes the manifest SHA to GITHUB_OUTPUT only after that phase completes successfully.

The official GitHub dependency/output contracts and official v4 artifact action inputs/outputs were read. The source uses the supported forms. Failure uploads use always(), while subsequent jobs still depend on successful predecessors. Four original checkouts plus the separately bound author checkout, all twelve run blocks, fixed tools, explicit bash phase commands, unchanged static pass sequence and fixed stacks remain in place.

No definite YAML, dependency or registration blocker was found. **No source fix is justified by this observation.** The first job was unassigned; the cause of its queue delay remains unknown. The 90-minute per-job limits and future artifact handoffs still need actual execution evidence.

## Scope and files

Only source text, primary documentation, and API/JSON data were read. No shell, YAML parser, Python/AST, compiler, native gate, provider, subject or guest was executed. No ref, dispatch or rerun was changed. This review gives no new static/native PASS and leaves the original cancelled c36 result unchanged.

- `api/`: seven untouched state responses and the exact source Git commit.
- `source/`: the complete reviewed workflow.
- `workflow-review.json`: per-job source identities and all twelve run-block hashes.
- `report.json`: direct evidence, list discrepancy, source review and explicit limits.
- `manifest.json`: exact payload lengths and SHA/Git blob identities.
