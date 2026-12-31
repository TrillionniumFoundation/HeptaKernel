# Runtime105 source reviews and retained component records

This directory records source review of the additive user-entry runtime105
composition and its proposed hosted verification workflow. It does not record
a completed runtime105 link, a final-image stack qualification, a runtime105
guest run, or a change to the repository's default kernel. Whole-Linux
acceptance remains `HOLD`.

## Historical records are preserved byte for byte

The four copied records below retain their original contents, including paths,
source identities, execution scope, and earlier unsuccessful audit history.
Their identities are listed in `manifest.json`.

| Record | Original scope |
| --- | --- |
| `composer-review-r1.json` | Earlier independent source review of the actual assembly edits, ABI, composition, physical bindings, and four unchanged stack gates. |
| `guest-adapter-review-r1.json` | Independent review and guarded source check of the final provider, observer, runner author, and runner. The check executed no compiler, native subject, or guest. |
| `component-replay-audit.json` | Original audit of saved native-component replay. Its nine objdump process launches have matching posix_spawn audit events; these are nine decoder processes, not eighteen. No HIA compiler, subject library, or guest executed. |
| `component-saved-controls-report.json` | Original nine corruption controls against the saved component report, with exact positive replay and record identities. No new native or guest observations were generated. |

The earlier composer review predates three later files. Its original hashes
have not been replaced with the final hashes, and it does not certify the
final bytes of these three files:

| File | Earlier bytes / SHA-256 | Final bytes / SHA-256 |
| --- | --- | --- |
| `tools/build_disk_init_user_entry_runtime_v1.py` | 21,075 / `a2fd0ac0916753766d3ec55ce088f42e30ab01beb1f4e5c9b3fd82cd47f957d9` | 22,005 / `7767a118167f298303346a0c4ad19cf858be20cb6133694244828b7b33cb4663` |
| `tools/disk_init_user_entry_runtime_v1.mk` | 834 / `d5e3d37274635ff8bd66bfd44551d8a39b0faa81342452abd69e6b1a9c3ba7dd` | 1,474 / `6dbc67f5829227b8264015d0f1cb451bb7a8051a533dbc468dcc7bb9c7c3d6b3` |
| `docs/native-disk-init-user-entry-runtime-v1.md` | 2,662 / `d6f0a85c2bf71b1721a37c58631f188cb6aa820a6b5b7506f87e885c2d8746b7` | 4,939 / `009b3cf5ac2d7fcef492c81850724bb866e72e2c30fe6cf0203b7bdbaea78831` |

## Current reviews have separate identities

`final-composer-review.json` records the author's correction of an actual
saved-report omission found during final review. The intermediate 21,957-byte
builder (`eb7c489c296599b1c28b13930ba990a6c15462099a967f511cc4bd6e3d127dee`)
allowed the complete output inventory check to be skipped by deleting the
`artifact_manifest` field. Every valid build already supplied that field.
The final builder requires the exact manifest before ancestor verification
and rechecks it after all original image and stack proofs.

`final-composer-independent-review.json` is the separate independent review
of the corrected builder, Make include, and documentation. It reconstructs
the complete intermediate module AST from the final module and confirms
that only the manifest helper and its two mandatory invocations changed.
The twelve real-directory protocol controls exercise the current manifest
reader and early refusal path; they do not simulate successful image or
stack gates. Neither new review replaces historical measured identities.
The final provider, observer, runner author, and runner still match the
source identities in `guest-adapter-review-r1.json`.

`root-hosted-workflow-review.json` is the earlier root review of the proposed hosted
workflow and its later runner-local default-entry experiment. It reviews the
required real build, image controls, complete 24-case guest campaign, original
saved aggregation, and the subsequent two-change Make candidate. It is not a
GitHub Actions execution receipt. The repository default is not changed by
this review bundle.

`root-hosted-workflow-review-r2.json` separately binds the final fast workflow
and manifest correction while retaining the unchanged hosted-workflow
identity. The earlier root review is preserved byte for byte.

The `protocol/` directory retains original execution streams, source-check
receipts, and copy inventories for the recovery, runtime104 campaign,
production-entry and workflow metadata controls. Older workflow receipts
keep their original source hashes; later receipts explicitly identify
which sources changed and which unchanged hosted controls were reused.
These are protocol and source checks, not native-kernel or guest execution.

`summary.json` binds the current source identities, preserved records, and
new review identities. `manifest.json` binds the complete regular-file
contents of this directory except the manifest itself. Packaging and hashing
these records creates no new HIA, native-subject, or guest qualification.

## Execution remains required

The actual runtime105 composition must pass the original runtime104 baseline
verification, final105 ELF and physical/call bindings, and all four unchanged
stack proofs. Its actual PC/Q35 campaign must then run all 24 required cases
and pass the original saved aggregate before any default-entry experiment is
eligible.

The earlier runtime101 build and the frozen-native recovery attempt failed;
their failure records are retained separately in
`../runtime101-frozen-native-recovery-v1-20261230/`. The observed SIGKILL has
not been assigned an unproved cause. No source review here changes either
failure to `BUILT`, and none replaces an original execution gate.

The initial-user-entry native component's existing qualification is also
separate from whole-image qualification. Its saved records remain tied to
the original native report and compiler evidence. The unexpected-return
stage has native component coverage; a positive guest path for that stage
has not been qualified.
