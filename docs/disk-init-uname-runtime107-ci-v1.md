# Runtime107 continuous integration

The `hia-uname-runtime107-v1.yml` workflow builds and executes runtime107 from
the complete, original runtime105 checkpoint. It starts when the runtime105
production workflow completes successfully on `main`; a manual dispatch accepts
one successful runtime105 run ID. This is one build-and-test dependency chain.

## Inputs and restoration

`restore_hia_runtime105_checkpoint_v1.py` selects the exact successful workflow,
repository, branch, source commit, run attempt and qualified-checkpoint artifact.
It rejects incomplete artifact listings, ambiguous artifacts, expired artifacts
and artifacts from another run or commit. Authentication is confined to the
metadata request and the pinned official artifact download action.

The complete tar archive and its index are checked before the original output
directory is created. The reader verifies the complete member inventory, regular
file sizes and SHA256 values, directory and file modes, and the original root
mode. It rejects links, sparse members, duplicate members, path traversal,
unexpected files and overlapping roots. Extraction uses fresh files and
directory-relative operations with no-follow opens. A separate filesystem pass
then verifies every restored file and directory. The original context and entry
report must identify the selected run and the restored absolute output path.

The reports retain their original bytes and paths. Restoring an archive records
`RESTORED` with zero new guest executions; it does not award kernel qualification.
The original source checkout path and host tool identities must still match when
the native execution driver starts. A toolchain change requires a compatible
qualified baseline, rather than editing old receipts.

## Execution clock

Before downloading the baseline, the workflow imports the complete production
provider and observes the host's actual Linux monotonic clock domain. The receipt
records the boot ID, time namespace identity and offsets, interpreter and imported
local source identities. Missing namespace information fails the preflight; test
fixtures cannot substitute for this observation.

After both unchanged images have been fully rebound in the current execution
environment, the campaign freezes one `execution-clock.json`. Every guest and the
saved aggregate must use that exact receipt. The historical runtime105 timestamps
remain unchanged and are not compared with another host's monotonic clock. Saved
aggregation checks the frozen receipt without creating a new execution epoch.

## Actual execution

`run_disk_init_uname_runtime107_ci_v1.py` receives the restored baseline root and
a separate, new campaign output. It checks the retained source, tool and compiler
identities and obtains the user-views, disjoint and Core compilers from the
original runtime101 ancestry. It executes the existing programs in order:

1. Check the complete runtime107 guest source bindings.
2. Compile the HIA caller and execute the complete native UTS owner qualification.
3. Exercise the independent owner/object binding controls.
4. Compose runtime107 through the original runtime105 verifier and all four
   whole-image stack checks, then independently read back the completed build.
5. Execute all 30 guest cases: the 24 retained cases, four owned-uname cases,
   and two genuine unconnected-runtime105 controls.
6. Independently replay the complete saved campaign with zero new guest boots.

The driver saves exact stage commands, environments, output streams and outcomes.
Private temporary storage and explicit fixture-tool paths are part of the run.
A failed stage stops subsequent stages and preserves the available diagnostics.
Only the complete successful execution and aggregate can qualify this runtime107
matrix. The workflow does not change the repository's default Make target.

## Evidence retention

`archive_uname_runtime107_ci_v1.py` freezes every tracked input under `arch`,
`compatibility`, `src`, `tests` and `tools`, together with the three relevant
workflows, before the first provider import. It checks the source commit, index,
complete file set, regular file contents and modes. It also extracts the unchanged
complete evidence archiver from the runtime105 workflow. Before packing it checks
the frozen sources and archiver again. The resulting archive contains the downloaded original checkpoint and index, the
restoration receipt, the complete new campaign, the original stage streams, and
the CI source copies. File modes survive transport; the packed archive is read
back before upload. Failed runs also preserve diagnostics.

The separate `hia-runtime107-boundary-checks-v1.yml` workflow performs the same
early source freeze and real host clock observation, then runs the checkpoint,
process, archive, qualification, reader and clock regression tests. Its artifact
retains original streams and source copies even when an early preflight fails.
These checks execute no HIA compiler or guest image.

The artifact format is `heptakernel.production-entry-ci-archive.v3`; the
runtime107 build and guest reports keep their own schemas. Archive integrity,
component qualification, image construction and guest qualification are separate
results. Passing this workflow does not establish complete Linux replacement.
The full Linux acceptance status remains `HOLD` until the repository's remaining
architecture, ABI, subsystem, concurrency and workload obligations are met.
