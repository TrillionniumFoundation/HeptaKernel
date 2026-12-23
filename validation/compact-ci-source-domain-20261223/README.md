# Compact CI source-domain regression

The [technical note](../../docs/native-hia-compact-ci-source-domain.md) explains
the failed composition, the minimal workflow change and the actual regression
campaign. `summary.json` records the successful corrected run and separately
identifies the expected old mixed-source failure.

`compact-ci-source-domain-originals.tar.xz` retains original source snapshots,
native outputs, qualification observations and command streams.
`archive-manifest.json` records every archived member, including the deliberate
relative symlink used by the released-source rejection fixture. All members
were reread after packing. The upstream Git object databases are excluded;
the pinned upstream worktree source files are included.

Within the archive, `commands/exact-workflow-step/` contains the complete
successful command and output streams. `fixed-workflow.yml` is the actual
workflow input, and `exact-workflow-step.py` is its unchanged extracted Python
block. `commands/mixed-source-negative-control/` and
`mixed-source-negative-control/` retain the reproduced refusal. The first
source-controls command omitted its required output argument and exited 2;
that setup failure is retained separately from the corrected passing campaign.

All archived execution results were regenerated after the earlier executor
replacement. Lost temporary output from the replaced executor receives no
retained evidence credit. The successful compact qualification covers 204
ordinary native subject calls and 24 compiler-entry calls, with zero guest or
privileged execution. Full Linux acceptance remains HOLD.

## Archive reconstruction

The connector has a 16 MiB request limit, so the complete XZ stream is stored as
two consecutive byte ranges. Neither the original tar stream nor its contents
were changed. Download both files into one directory:

- [compact-ci-source-domain-originals.tar.xz.part01](compact-ci-source-domain-originals.tar.xz.part01)
- [compact-ci-source-domain-originals.tar.xz.part02](compact-ci-source-domain-originals.tar.xz.part02)

```sh
cat compact-ci-source-domain-originals.tar.xz.part01 compact-ci-source-domain-originals.tar.xz.part02 > compact-ci-source-domain-originals.tar.xz
sha256sum compact-ci-source-domain-originals.tar.xz
```

The reconstructed file must have SHA-256
`ea09ec93aea4d3fab4c2d194f7bfafbc75e56f7279510ea9084b8653b06065c4`
and size 14,119,732 bytes. Per-part identities are in `summary.json`.
