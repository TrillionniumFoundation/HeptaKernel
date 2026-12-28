# Portable production toolchain restoration CI

The workflow [.github/workflows/hia-production-runtime-toolchains-v1.yml](../.github/workflows/hia-production-runtime-toolchains-v1.yml) checks the portable thirteen-profile restoration entry on relevant pushes to `main` and pull requests. It has no schedule. Its three admission stages are the existing ten archive and identity test methods, a restoration into a fresh directory outside the checkout, and a complete read-only verification of the restored cache.

This job checks the compiler inputs required by the production runtime builder. Its scope is **zero new HIA compiler invocations, zero native subject calls, and zero guest executions**. The production runtime build and guest matrices retain their own gates and evidence.

For capsule curation, profile provenance, the restoration API, and release admission boundaries, see [production-runtime-toolchain-restoration-v1.md](production-runtime-toolchain-restoration-v1.md).

## What a passing job establishes

The workflow runs the existing entry points directly:

```sh
python3 -I -S -B tests/test_hia_production_runtime_toolchain_restore_v1.py
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output "$HIA_PRODUCTION_TOOLCHAIN_CI_ROOT/restored"
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only "$HIA_PRODUCTION_TOOLCHAIN_CI_ROOT/restored"
```

The output root is allocated from `RUNNER_TEMP` with the GitHub run ID and attempt number. The restoration directory must not already exist and must be outside the checkout. The cache verification follows restoration in the same job and reopens the resulting files.

| Check | Required result |
| --- | --- |
| Archive and identity tests | All ten test methods pass, including the positive regular-member round trip and grouped refusal cases. |
| Capsule admission | Four pinned archives and manifests; all 6,954 regular members checked before restoration writes. |
| Restored inventory | Exactly 3,422 selected regular files with their original content and member modes. |
| Compiler admission | Twelve unchanged original validators and the original Core compiler identity gate, covering all thirteen profiles. |
| Runtime mapping | The original thirteen flags in order, with exactly twenty-six arguments; Core names a compiler file and the other profiles name directories. |
| Cache admission | Full archive, file, source, admission result, compiler identity, and path-mapping recheck returns `RESTORED_READBACK_PASS`. |
| Execution scope | The restoration and cache reports each retain zero compiler invocations, subject calls, and guest executions. |

The ten methods cover inert archive handling, path and member-type rejection, duplicate/unknown/missing members, incorrect content/length/mode/payload bounds, pinned input and JSON identity, catalog identity, output boundaries, descriptor-based writing, complete tree identity, and the qualification execution/read guard. Methods can contain several independent refusal cases; this is not a count of native executions.

The summary compares the fresh report, CLI output, and verified cache mapping, then rechecks the complete saved input snapshot against the checkout. It records all thirteen profile paths and SHA256 identities. The original restorer performs the substantive admission; a summary label cannot replace an original validator result.

## Source and host identity

The workflow follows the existing Debian CI convention in this repository:

| Dependency | Selection |
| --- | --- |
| Runner | `ubuntu-24.04` |
| Container | `debian:trixie-slim` |
| Checkout action | `actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803` |
| Artifact action | `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` |
| Host packages | `ca-certificates`, `git`, and `python3` |

The action revisions are fixed commits. The Debian container is a tag, and package installation uses the container's configured repositories. This workflow does not claim an immutable container or package set. Each run records the actual Python executable identity and version, OS release text, source commit, tracked checkout status, and relevant GitHub run identifiers.

The checkout includes the admitted source directories and three validation directories containing the four capsules. Credentials are not persisted. Workflow permissions are `contents: read`. No external checkout or old operator-specific toolchain path is needed.

The input snapshot contains the catalog's 101 validator-input files, all four original archive/manifest pairs, the restorer and tests, the restoration documentation, and this workflow and document. Every copy is read back and indexed by bytes, SHA256, and actual checkout mode. This records the job's bytes even when a pull request is tested through GitHub's merge commit.

## Evidence and failure behavior

The job retains the exact argument array, stdout, stderr, and exit status for each admission stage. A failing stage fails the job and prevents later admission stages from running. Evidence packing still runs for files that exist at that point.

The complete artifact is a `tar.xz` archive and an adjacent JSON index. It includes:

- Saved source and capsule inputs with `inputs.json`.
- Raw admission commands, outputs, and exit codes.
- The complete restored directory, including compiler files, required release-admitted data, and `report.json`.
- `summary.json` only when all admission and continuity checks passed.

The writer accepts regular single-link files and rejects links and special objects. It preserves each file's mode, then reads every archive member back and checks name, type, size, mode, content identity, and exact bytes against its source. The adjacent index records all members and the complete archive identity.

`ARCHIVE_READBACK_PASS` describes archive transport. It does not imply that compiler admission passed. The index separately records whether the success summary exists, and the Actions job retains any admission step's failure status. An early failure can produce a valid evidence archive containing a failed or incomplete campaign.

If packing fails, an unpacked diagnostic artifact is attempted. This fallback is useful for logs but is not a mode-preserving qualified cache: ordinary artifact transport can normalize file permissions. The indexed `tar.xz` is the complete deliverable. Retention is thirty days.

Reports preserve the run's absolute output directory. Moving an archived tree does not rewrite its original path mapping or make it pass cache verification automatically. To use another destination, run the pinned restorer into a fresh external directory and preserve that new report.

## Historical qualification boundaries

The workflow preserves the distinction between a complete manifest-bound qualification tree and a release-admitted closure. Core, kernel, views, subviews, disjoint, capture, user-frame, and irq remain release-admitted closures. The other five profiles retain complete manifest-bound qualification trees.

A passing job means the current release's original admission functions accept the restored, identity-bound inputs. It does not supply missing historical trees, alter original locks or reports, or replace separate production build and guest evidence.

## Validation of the workflow change

The workflow can be checked without production compilation by parsing the YAML, checking every shell block with `bash -n`, compiling each embedded Python block for syntax, and replaying the three published restoration commands in a fresh external directory.

Such a command replay is evidence about the workflow's scripts and restoration entry. It is not a GitHub-hosted run or proof of the tagged Debian container. A hosted run is established only by the corresponding Actions run and retained artifact after publication. The workflow records those identifiers when it executes.
