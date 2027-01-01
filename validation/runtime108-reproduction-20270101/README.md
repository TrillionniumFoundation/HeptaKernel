# Runtime108 reproducible source and baseline preparation

The permanent runtime105 capsule supplies the original build used by the optional
108-object composition. The new restoration entry verifies the complete published
outer archive and restores the original embedded build at its pinned absolute path.
It preserves the original source, compiler, native-tool, archive-member, mode and
provenance checks. The historical source run remains recorded as a failed workflow;
its valid build is not relabeled as a successful guest qualification.

## Executed checks

The independent restoration completed with exit status zero in 15.794 seconds.
It read every one of the 5,718 outer members and 34,448 embedded build members.
The restored build contains 1,159,426,413 payload bytes. The execution ran in a
fresh isolated container with the original source and publication archives read only.

The source staging exercise completed with exit status zero in 1.198 seconds.
It preserved all 617 original inputs, installed 82 frozen overlay files and one Make
entry, and verified the result again. The candidate checkout had ordinary Git modes;
the installed files received their exact frozen modes. Three actual corruptions were
rejected: an original source byte, an overlay source byte and an installed file mode.
Each original value was restored before the final replay. This run used the r2
consumer snapshot; the subsequent guest-observer correction is recorded separately.

## Original evidence

`original-restore-and-staging.tar.xz` contains 182 complete original files:
commands, stdout, stderr, process results, restoration metadata, the staging reports,
tool sources, installed source snapshots and saved preimages. Its expanded payload
is 2,800,839 bytes. The immutable runtime105 build and its large embedded archive
remain in the existing permanent publication rather than being duplicated here.

The source host and an independent desktop readback both verified every archived
file, byte count, mode and digest. `original-restore-and-staging.index.json` lists the
complete contents; `readback.json` and `independent-readback.json` record the checks.
`process-observations.json` preserves the tool-reported terminal process states.

These are executed restoration and source-preparation checks. They add no native
subject calls or guest executions. Runtime108 guest qualification has its own reports;
default runtime adoption and full Linux acceptance remain HOLD.
