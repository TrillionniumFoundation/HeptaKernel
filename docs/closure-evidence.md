# Source-bound whole-target qualification receipts

`tools/check_closure.py` is a mechanical prerequisite checker. It does not run
the kernel or authenticate the conclusions of a test campaign. A result of
`MANIFEST_READY_FOR_INDEPENDENT_REVIEW` always has
`independently_qualified: false` and still requires independent review.

The existing `heptakernel.linux-coverage.v1` ledger remains readable. Its current
unfinished rows keep their original evidence and continue to report `HOLD`.
No old report is silently upgraded to qualify a new source candidate.

## Candidate source identity

The checker obtains tracked and nonignored new paths from the repository's Git
inventory, then reads their **actual checkout bytes**, not their staged blobs.
The snapshot includes implementation, bootstrap/compiler overlays, compiler
locks, build rules, tests, independent observers and CI workflows. Each record
contains the repository-relative path, executable/nonexecutable mode, byte size
and SHA-256. Changes to a source, an observer, a lock, a build rule, a workflow,
a new nonignored input or an executable bit change the candidate identity.

The candidate digest is the SHA-256 of the UTF-8 JSON encoding of:

```json
{"schema":"heptakernel.candidate-source.v2","files":[...]}
```

JSON keys are sorted with separators `,` and `:`. File records are sorted by
path. The checker uses the same canonical encoding as `canonical_sha()`.

The ledger itself (`compatibility/coverage.json`), `validation/`, ordinary
`docs/` content, and `README.md` are excluded to avoid evidence/ledger
self-reference and changes to descriptive prose invalidating an unchanged
implementation. Files under `docs/patches/` are included as build inputs. Git-ignored
generated outputs are not source inputs. The campaign must separately retain
the exact executable/tool identities and loaded-image evidence required by its
scope. Implementation paths in a claimed qualification must belong to the
candidate source inventory; reports or files outside that inventory cannot
substitute for implementation.

The `--root` must be the actual Git repository or worktree root. Unavailable Git
inventory, deleted tracked inputs, source symlinks, nonregular/submodule inputs
and an empty inventory prevent readiness. The checker repeats the source
snapshot after checking the ledger; a change during the check also means HOLD.
This detects source drift and does not replace a frozen, trusted execution
environment or prove the absence of malicious concurrent writers.

To obtain the complete source inventory for a frozen candidate:

```sh
mkdir -p build
python3 -B tools/check_closure.py --candidate-only > build/candidate-source.json
```

This command records an identity. Its successful exit is **not** a
qualification result. Run the appropriate independent campaign against that
candidate, retain its original inputs and outputs, and verify the candidate
identity is unchanged before producing a qualification receipt. Do not attach
a new candidate hash to old execution merely because the old report exists.

## Qualification envelope

Every row promoted to `VERIFIED_SCOPE` or
`NOT_APPLICABLE_WITH_EVIDENCE` needs a `qualification` reference containing a
repository-relative `path` and lowercase `sha256`. Store the receipt under
`validation/` so it does not become part of the source input it describes.
Legacy in-progress rows do not need that field. A shared campaign may qualify
multiple obligations with one receipt, but must bind every obligation separately.

The referenced JSON has this structure:

```json
{
  "schema": "heptakernel.candidate-qualification.v1",
  "status": "PASS",
  "candidate_sha256": "<current candidate source SHA-256>",
  "obligations": [
    {
      "kind": "gate",
      "id": "memory-management",
      "status": "VERIFIED_SCOPE",
      "declaration_sha256": "<canonical row SHA-256 excluding qualification>",
      "implementation_paths": ["src/example.hepta"],
      "evidence": [
        {
          "path": "validation/candidate/campaign.json",
          "sha256": "<retained original campaign SHA-256>"
        }
      ]
    }
  ]
}
```

The placeholders above are not valid hashes and are not an executable example
of a qualified memory manager. Each real binding must exactly match the row's
status, implementation paths and complete evidence reference list. It also
binds the canonical SHA-256 of **all row fields except `qualification`**. This
prevents weakening an acceptance statement or replacing an evidence reference
after execution while retaining the same receipt. If the row contains
`baseline_evidence`, include that exact list in the binding as well. All
evidence and baseline-evidence references for a claimed row must have hashes;
an unhashed path cannot qualify it.

`kind` is `gate`, `source` or `syscall`. The identity is respectively the fixed
gate ID, the upstream source-family path, or
`<number>:<abi>:<name>` from the fixed syscall table. Each requested pair of kind
and ID must occur exactly once in the receipt. A missing, duplicate, transplanted,
non-PASS or differently bound receipt keeps that obligation pending. Supported
baseline obligations cannot be removed through `NOT_APPLICABLE_WITH_EVIDENCE`.

## Diagnostics and migration

The current candidate inventory uses `heptakernel.candidate-source.v2`.
It includes tracked and nonignored new files under `docs/patches/`, because
those files can be functional build inputs. For example,
`tools/build_hia_vfs_preadv2.py` compares the complete
`docs/patches/native-vfs-preadv2-owner.patch`, and the disk-init RWF provider
builder retains that patch in its source closure. Excluding that file from
the whole-candidate identity would omit a dependency checked by the actual
provider build.

Ordinary documentation and retained validation reports remain excluded.
Changing a build patch now changes the candidate digest and invalidates a
receipt for the previous candidate. Original v1 receipts remain historical;
the checker does not relabel their candidate identities or treat them as v2
qualification. The qualification envelope format remains v1 because its
candidate digest already binds the versioned inventory schema. No whole-system
gate, source-family obligation, syscall row, or completion flag changes here.

The default closure report includes `candidate_source`, the source-file count
and `evidence_diagnostics`. Empty evidence for unfinished rows is counted by
kind without printing hundreds of identical errors. Declared evidence that is
missing, empty or has a wrong hash is reported with its obligation, path and
expected/actual digest. Claimed rows additionally expose missing qualification,
wrong candidate, changed obligation, unhashed evidence and excluded or absent
implementation reasons.

Existing reports remain valuable historical evidence. They cannot satisfy a
whole-target gate for a later candidate without a newly executed, independently
reviewable qualification envelope for that exact candidate. The checker does
not provide a command to bless historical reports automatically. No whole Linux
gate is promoted by introducing this format.

`tests/test_closure.py` uses an isolated synthetic Git repository to exercise
mechanical readiness and hostile changes. The synthetic fixture is expressly
not executed HIA or Linux evidence. Its controls cover stale code/build/test/CI
inputs, build patches stored under documentation, legacy v1 candidate receipts,
new input files, executable permissions, missing inputs, symlinks,
evidence corruption/removal, wrong or transplanted receipts, changed acceptance,
unhashed evidence, unsupported not-applicable claims and source changes during
inspection. The existing fixed-baseline and scope-reduction controls remain.
