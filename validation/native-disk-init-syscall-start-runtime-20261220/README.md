# Runtime98: native HIA GS/SYSCALL startup

**Qualification: PASS for the fixed disk-init scope.** The fresh default image
contains 98 native objects and 25 assembly CALL sites. Seven binding/stack
campaigns passed 468 rejection checks. The normal-media and read-only-media
campaigns passed 24 PC/Q35 boots, 616 actual syscalls and 616 completed returns.

This evidence fixes the runtime source at commit
`50b81576363f7655f9b11a312aa2745206b1347b` and the current-source workflow
compatibility change at `a4f36d56ed2adb17bedf5a9db3c01ce45327be16`.

- `summary.json` binds the actual image identities, four stack bounds, selected
  campaigns and their source/tool records.
- `source-files.json` pins the 41 implementation/configuration files by both
  SHA-256 and Git blob identity.
- `binding-execution.json` and `guest-executions.json` retain the actual
  command outcomes and report identities.
- `build-evidence-receipt.json` and `checks-archive-execution.json` record
  complete archive member comparisons.
- `ci-compatibility/` contains the separately published workflow repair and
  its targeted checks against the actual runtime98 reports.

## Complete evidence archives

The two archives are available as 52 ordered binary parts. Their offsets, sizes,
SHA-256 digests and Git blob identities are recorded in `artifacts.json`.

| Archive | Compressed bytes | Parts | Members | Uncompressed bytes |
| --- | ---: | ---: | ---: | ---: |
| `build-evidence.tar.xz` | 38,561,572 | 33 | 19,268 | 1,058,550,776 |
| `checks-evidence.tar.xz` | 22,333,444 | 19 | 5,909 | 1,262,876,269 |

The build archive SHA-256 is
`055b103fdebf33511b0dcc7fb4401ad3357e7b0fe3bae1857ecb2978d93c6244`.

The checks archive SHA-256 is
`d01f71db0733f2d87752506914652bda1858aff1e267df362e697a7acbd08418`.

From a repository checkout, reconstruct both archives with the standard-library
helper:

```sh
python3 -I -S -B validation/native-disk-init-syscall-start-runtime-20261220/restore_evidence.py \
  --output-dir build/restored-runtime98-evidence
```

The helper checks each part and the complete output archive. It writes the
verified archives without extracting them. A matching existing output is
verified and retained. The actual two-archive restoration result is retained in
`restoration-check.json`; this packaging check adds no native or guest execution
credit. A second complete restoration into a new empty directory reread all 52
parts; its receipt is `fresh-restoration-check.json`, with the authoritative
terminal status in `fresh-restoration-process-status.json`. The upload-stage
record `binary-upload-handoff.json` binds all immutable Git blobs.

The checks archive retains all seven binding/stack campaigns, both complete
guest campaigns, source freezes, command logs, the recovered failed build
attempt, and the CI compatibility evidence selected when the archive was frozen.
The member manifest inside it identifies every captured file. Later publication
readback receipts remain separate from the frozen archive. `checks-scope-receipt.json`
records the exact snapshot boundary and omitted later files;
`checks-archive-process-status.json` retains the authoritative terminal status of
the archive verification process.

The [integration contract](../../docs/native-disk-init-syscall-start-runtime.md)
describes transport, predecessor records, exact verification scope and remaining
kernel work. Existing qualified compiler toolchains and the pinned QEMU runtime
are separately identified; these archives exclude those external installations.
The 82-target matrix and whole-Linux ledger remain separate from the completed
campaigns.
