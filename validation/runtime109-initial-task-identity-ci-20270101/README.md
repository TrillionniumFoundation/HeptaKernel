# Initial-task identity109 CI entrypoint qualification — 2027-01-01

This capsule records the isolated source staging and the strict execution-clock CLI for the published initial-task identity109 profile. The default runtime remains 105 and full Linux acceptance remains HOLD.

## Actual results

- Nine real staging commands: five successful commands and four expected refusals.
- The exact 617 + 82 + 17 + 34 source union contains 750 qualified paths.
- The retained Make file and three identity entrypoints bring the isolated target to 754 regular files.
- All 717 protected paths and the original build report remained unchanged.
- The 34 identity source modes were restored exactly: 22 files at 0600 and 12 at 0644. The three entrypoints are 0644.
- The strict clock CLI completed the actual 109/108 graph binding and live readback: BOUND, exit 0, empty stderr, 1387.531307046 seconds.
- The new clock is 3273 bytes, SHA-256 aaad138ba969c6f0299d3ede1d9b0f7dcba0766937a3c8f2a76eb94f16b5203a.
- This qualification adds zero HIA compiler invocations, native component calls, or guest executions.
- Make dry-run, YAML parsing, all 12 shell syntax checks, and the embedded Python syntax check passed. A hosted workflow campaign has not been executed by this qualification.

The source and usage documentation is `docs/runtime-initial-task-identity-ci-v1.md`. The exact six-file code/document handoff is `source-handoff.json`; its 27 published predecessor files were independently compared byte for byte.

## Complete archive

`original-runtime109-ci-staging-clock.tar.xz` contains 2154 regular members and 77689418 original payload bytes. Its compressed size is 4050624 bytes and SHA-256 is:

`94a036fc3b6bc3aadda5eb10e1eba04aea311ab970e913a50f5ec139c811cd83`

The archive includes both source-stage fixtures, all command records and logs, staged snapshots and preimages, the complete final source inventory, the source package and proof, the exact original 105/108/109 build reports, the clock CLI output and container record, and the launch-fence/reconciliation provenance. The original production graphs and guest raw evidence remain in their separately published runtime105, runtime108, and runtime109 capsules.

The first source-stage fixture failed before any stager call because its initial source materialization omitted an old runtime108-only consumer. Its complete original partial fixture is retained. The successful second fixture obtained every dependency only from qualified exact-byte sources.

The first clock launch retains an unknown historical outcome. Its original request was officially fenced, then a separate reconciliation checked the old unit, named container, and expected outputs as absent. The request was not replayed. The successful new attempt used a new output directory and rechecked the exact fence and reconciliation before starting.

Archive member modes record the actual saved file modes. The installed frozen-source modes also have separate explicit staging checks.

## Independent readback

The original container and the desktop copy both streamed every archive member without extraction or target execution. `archive-readback.json` and `desktop-readback.json` contain their complete results. `transport-manifest.json` and `transport-readback.json` bind all 11 transferred evidence files by bytes, mode, and SHA-256.

Run the portable reader from a checkout:

```sh
python3 -I -S -B validation/runtime109-initial-task-identity-ci-20270101/verify_archive.py
```

The reader checks the archive's full digest, every declared regular member, exact path membership, size, mode and content digest. Its result does not add native or guest execution credit.

## Desktop transfer provenance

The first desktop transfer request also had an unknown historical outcome. Its official retirement fence is preserved in transfer-prior-fence.json; transfer-prior-reconciliation.json records the absent old unit and old target directory. The original request was not replayed. The successful replacement used the separate ci-evidence-r2 destination and repeated these checks before transfer.

The complete original tool launch, status, retirement, reconciliation and successful replacement receipts are preserved in transport-management.json. These transport records accompany the original archive without changing any archive member or any previously published source.
