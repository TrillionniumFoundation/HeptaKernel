# Wait4: a new campaign with canonical GCC tool paths

Status: **SOURCE_ONLY_PREPARED_NOT_EXECUTED**. This packet prepares a distinct bounded campaign. It does not report a new compiler output, native result, workflow run, or runtime qualification. ROOT is the sole publisher and workflow activator; this packet contains an inactive workflow template.

## The actual prerequisite

The original wait4 job completed with failure before any subject launch. Its complete report is `validation/hia-wait4-nochild-ci-8180/original-preflight-failure/report.json`: 3,205 bytes, SHA-256 `bd62346752058418750cf350f1173a4acfece038412af95e4dbdcc91866b2282`, Git blob `f6630dda4737c56b408bdcfbc7a206f72a0b4a4b`. The report records a missing `/usr/lib/gcc/x86_64-linux-gnu/13/cc1`, zero compiler/GCC/native attempts, zero launches, an empty command list, and `NO_SUBJECT_ATTEMPTED` with closed ownership and no reaped or signalled children.

Its terminal server identities are run `50417046306`, job `155557621401`, attempt `1`, head `d6040c3b120ec63726b37013d61cde9e4aae1964`. The complete report, full 33,226-byte job log, run JSON, jobs JSON and retained observation are preserved under [the original evidence directory](https://github.com/TrillionniumFoundation/HeptaKernel/tree/6bdeb4b915a28803a5e3048bce646ab24085a7b0/validation/hia-wait4-nochild-ci-8180/original-preflight-failure). The observation records complete report transport verification; this preparer does not claim to have independently read the artifact ZIP.

The new runner reads and verifies all eight exact prior inputs: those five evidence files plus the original runner, request and workflow. Their combined size is 160,115 bytes. It checks the original report's zero counters and empty command list, ownership closure, original error and absent native/restoration results, and matches complete terminal run/job records to the exact head, attempt and job name. It then checks the retained observation against the same facts. These inputs are copied as 0600 data under `prior/`; the new proof is saved as `prior-zero-subject-failure.json`. The full old job log is pinned as data; the new runner does not reparse the transport or invoke any old job.

## The concrete correction

The source of the resolution block is [the reviewed hash runner](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e07484ea6d1d4617afe9291255ca2b82711a15cd/tools/validate_hia_hash_components_once.py), Git blob `54e158e79ba016f1a2979f4183a6bc07fff534a2`. The complete 1,799-byte block is transplanted without changes.

The runner resolves `/usr/bin/gcc` through the filesystem, accepts a canonical `gcc-N` or `x86_64-linux-gnu-gcc-N` basename with major 1–999, and derives `cc1` and `collect2` from `/usr/lib/gcc/x86_64-linux-gnu/N/`. It does not run a discovery subprocess. It reads each selected host executable in full, including the actual Python executable, verifies executable mode and x86-64 ELF shape, records whole identities, and checks that the GCC symlink and derived libexec paths agree. The existing postcheck rereads all charged input files. These observations do not prove a complete dynamic SDK or runner-image closure.

The old request also pinned parent runner `d1a81a0cb9539c6dfc45c4557aaeef0febd5e354` at a path now containing the newer 54e158 bytes. This packet preserves the exact 54,605 old bytes at `validation/hia-wait4-nochild-tool-resolution-ci-8180/frozen-original-parent-runner.py.txt`, with the original SHA-256 `c89027e34e223f263955b2bdd6a375a1801945f3a4fad19b88ccd1cc5e0e9712`. The parent helper pin remains d1a81. That file is read and copied as data; it is not imported or executed.

## What remains exactly preserved

The complete prior runner is blob `1e591c681e139c11ce946e1ec85eb427c6506bc9`. Ten explicit source replacements can reconstruct the new source from it, and inverse replacements recover every original byte. `source-derivation.json` contains all before/after text, the identities of the 28 unchanged top-level functions, and the complete workflow transformations.

The unchanged functions include the original subreaper/pidfd ownership implementation, all archive restoration logic, command invocation and child limits, canonical object/ELF/relocation/linked-image verification, the complete fixture stdout parser, the four subject call sites, and input postchecking. Only admission and report metadata change; one pure-data prerequisite function is added.

All seven original request fields outside schema/campaign/files/host_tools are unchanged, including components, scope, limits, recovery policy, failure policy, claim limits and output transport scope. Fourteen original file rows are identical. The runner gets a new identity, and the original parent runner gets only the frozen path relocation. Eight exact provenance roles are added. The candidate HIA source, C fixture, reference header, ABI declaration, expected stdout, metadata, compiler archive and all existing provenance remain pinned to their original bytes.

The candidate remains a standalone C fixture with fail-if-reached host-import sentinels. The expected 6,056 entries and related counters remain expectations until a new actual run produces the complete result. They do not qualify real VFS providers, an ordinary32 composition, the default90 image, a Linux scheduler/wait syscall, or a complete Linux rewrite.

## Unchanged finite budget and new identity

| Item | Bound |
| --- | --- |
| HIA compiler attempts | At most 2 |
| GCC attempts | At most 1 |
| Native fixture attempts | At most 1 |
| Compiler timeout | 120 seconds per call |
| GCC / native timeout | 60 seconds each |
| Existing outer / working deadline | 480 / 465 seconds |
| Existing child CPU / address-space / file-size limit | 120 seconds / 2 GiB / 8 MiB |
| Whole charged data / single member / output reserve | 128 MiB / 64 MiB / 32 MiB |
| GitHub job timeout | 15 minutes |

The original ownership and alarm profile is preserved. There is no retry loop, no replay of a started or unknown original invocation, and no expansion of subject budgets. Success still requires exactly two completed HIA compiles, one GCC link and one native invocation, byte-identical compiler outputs, full ELF/metadata/relocation verification, the complete expected fixture stdout, postchecks and normal ownership closure.

The new campaign is `hia-wait4-nochild-8180-tool-resolution-01`, with job `finite-tool-resolution` and scene `heptakernel-hia-wait4-nochild-tool-resolution-ci-8180-01`. The request schema is `heptakernel.hia-wait4-nochild-tool-resolution-ci-request.v1`; result and admission schemas likewise include `tool-resolution`. The new runner requires the repository, branch, push event, first attempt, dedicated job, workflow ref/SHA and a run/head distinct from the original invocation.

The activation path is `.github/workflows/hia-wait4-nochild-tool-resolution-once.yml`. The inactive template responds only to a push changing that path on `codex/hia-shared-vm-8180`, uses the new concurrency group, explicitly checks out `github.sha`, disables persisted credentials and pins checkout/upload actions. It selects the 24 fixed input files plus the request and workflow: 26 exact sparse paths. The request is externally pinned by bytes, SHA-256 and Git blob.

## Saved evidence and qualification

The old complete-output exporter is unchanged. It reads only already saved `report.json`, `subject.o` and `native`, each bounded to 8 MiB, and emits complete BEGIN/PART/END records with 12,288-byte raw chunks, part SHA-256 and full file bytes/SHA-256/Git blob. Missing files are explicit. It never reruns a subject. The entire scene, including input copies, original streams, command receipts, traces and all failures, is preserved as an artifact for 14 days with hidden files included and overwrite disabled.

A saved PASS-looking report or a log prefix is insufficient. ROOT must bind the entire new report and outputs to the exact new server run, job, head and first attempt, terminal success and normal closure. A failed, incomplete or unknown subject remains a stop point; this source packet cannot itself authorize replay or close any native/runtime gate.

## Verification actually performed

Preparation used Git blob whole-byte readback and JavaScript only. The exact source forward/inverse relation, 28 unchanged function bodies, preserved request/input relations, complete workflow inverse relation, unchanged saved-output reader, embedded prerequisite bindings and actual retained zero-subject/server metadata were checked. No Python parse or execution, archive restoration, HIA compile, GCC link, native call, guest boot, workflow activation or ref update was performed by this preparer.

`repository-input-check.json` records that all 22 already-existing request input leaves match their bytes, Git blob and 100644 mode at commit `e07484ea6d1d4617afe9291255ca2b82711a15cd`. The new runner, request, active workflow path and frozen-parent path were absent there. The new runner and relocated parent are supplied as exact immutable blobs. That repository check is a fixed snapshot, not a claim about a later activation commit; the actual runner rechecks every selected full input.

Use `READY.json` and `source-manifest.json` for the exact packet identities. Independent peer review and the parent’s publication/activation remain separate evidence.
