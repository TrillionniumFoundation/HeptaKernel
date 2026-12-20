# Owned component CI and sparse cold bootstrap review

This publication adds the exact-commit CI entry point for the retained owned
getrusage copyout and captured-frame components. The five CI source files are
frozen by `owned-ci-final-independent-review-r1.json`. The original 175-input
copyout and 185-input frame graphs retain their exact bytes. Their union plus
the original Core bootstrap and five CI files contains 191 selected paths.

## Completed source review

The independent reviewer executed the complete `owned-source` target in an
isolated Git checkout containing exactly those 191 files. Both deterministic
authors and the Git blob/size/SHA receipt passed. Wrong `GITHUB_SHA`, changed
tracked input, each of the three incorrect checkout pins and an incorrect
artifact-upload pin were rejected in separate controls. Ten shell blocks
parsed, and the Make ordering retains two native graphs, both complete host
campaigns, four saved replays and the result check.

Two earlier failures remain in this directory with the final fix record:
the author CLIs take a boolean `--check` without a positional path, and all
three checkout occurrences must retain their exact pinned commit. The fixed
Make command and all four action-pin mutation controls passed. The initial
local partial-clone fixture limitations are also retained; they carry no
GitHub Actions or native execution credit.

## Actual sparse cold bootstrap on AI395

The separate durable job `1a2949f4bb0-d253-4bc` completed with exit code zero.
It created new sparse checkouts from the locked Core and kernel commits,
used the workflow's initial sparse patterns, materialized each producer's
729 declared `SOURCE_FILES`, and cold-built all six original producers:
Core, kernel, views, subviews, disjoint and User-view. Every bootstrap command
returned zero. `ai395-sparse-cold-bootstrap.py` is the exact executed program;
its stdout and authoritative terminal job status are retained here.

This operation closed the sparse-input availability check. It did not run
the 257 component host entries or any guest, and it was not a GitHub Actions
run. The six producers' own qualification work remains in their evidence;
zero here refers to added kernel component subject and guest calls.

### Complete evidence without duplicate compiler payloads

The sparse output contains 3,237 files and 100,698,405 payload bytes. Of these,
3,116 are byte- and mode-identical to members of the adjacent
[`task-getrusage-owned-ai395-20261220`](../task-getrusage-owned-ai395-20261220/)
archive. The delta stores all remaining 121 files and a complete manifest.
Every referenced base member and embedded delta member was read back on
AI395, and the local verifier independently reads the complete reconstructed
file set. No file is omitted from the reconstruction contract.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Base `evidence.tar.xz` | 2,665,132 | `0f30a3a0485a593df00016f945a137329231b6d9f5ba89777e93217f2e94af49` |
| `sparse-cold-evidence-delta.tar.xz` | 183,544 | `205d47fac7b6d9f527795e02a398a185ea5c6938aad14c31f248b947491b4aa4` |
| Delta embedded `MANIFEST.json` | 912,773 | `7fe2cf4ad4b1bf84e55f5ff3099e28d59d8bb371cee65efe644a58265b2c4b57` |

From the repository root, replay the byte-level sparse evidence check with:

```sh
python3 validation/task-getrusage-owned-ci-v1-20261220/verify-sparse-evidence.py
```

This only reads retained evidence. `sparse-cold-local-readback.json` records
the publication-time result. The exact delta-archive program and remote
archive receipt are retained as well.

## Workflow behavior and remaining gates

The workflow builds both six-object graphs, executes the original 129
copyout plus 128 frame host entries, and verifies all four saved reports.
It keeps the original producer and Action commits, checks all selected Git
inputs before and after execution, and uploads all component and compiler
evidence even after failure. Adding and reviewing the workflow does not
constitute a successful Actions run.

The existing native requirements remain 72,880 and 80,656 bytes under the
separate source-declared 262,144-byte component profile. The original
65,536-byte standalone check is still HOLD. Default routing, a proved
integrated caller stack, live accounting, real privileged copy and full
Linux acceptance are not established by this CI publication.
