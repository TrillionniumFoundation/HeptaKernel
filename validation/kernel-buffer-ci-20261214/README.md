# Typed kernel-buffer CI evidence — 2026-12-14

The dedicated GitHub Actions run for source commit
[`423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65)
completed successfully. This directory retains the complete decoded job log,
GitHub API responses, the exact final JSON payload printed to stdout, and
independent source/identity cross-checks.

## Actual run

- Run: [49340737632](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49340737632), attempt 1.
- Job: [151836758677](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49340737632/job/151836758677).
- Job interval: 2026-12-14 16:56:40–16:58:47 UTC.
- All recorded job steps concluded success.
- Compiler: 912,902 bytes, SHA-256
  `b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`.
- Authored compiler shape: 143 functions, 1,991 blocks, 10,431 operations.
- Source-bound bootstrap requires four native generations with that identical
  compiler identity and unchanged capacity limits.

The final receipt records 27 ordinary subject objects and 745 calls, 37
complete old kernel/selector objects preserved, seven new-profile compile
refusals, 66 source inputs reread and 628 artifacts reread. Its exact-source
Git blob comparisons and strict empty Git status check completed successfully.

| Ordinary campaign | Calls |
|---|---:|
| Exact 32-byte mutable-view probe | 36 |
| Mixed scalar/read-view/mutable-view/scalar | 324 |
| Thirteen layouts occupying all six register words | 208 |
| Eleven scalar parameter/result types | 176 |
| Void result | 1 |
| **Total** | **745** |

The separate signed-normalization stack campaign admitted the three exact
original RAX normalization encodings and refused five other encodings. It
performed zero native subject calls. The unchanged producer stage separately
reports 128 selector subject calls and 256 selector oracle calls; those calls
are not included in the 745 typed-buffer calls.

## Retained evidence and byte identities

`job-151836758677.log` is the complete decoded UTF-8 content returned by the
GitHub job-log API connector, without normalization: 127,973 bytes, SHA-256
`53f30eddcb53daca18c16685e92a1482a2bbd47d7de211865e8584ad6540ae4a`.

`ci-receipt-stdout.json` is the exact JSON payload from the final successful
stdout line, with one newline. It is not claimed to be the differently
formatted on-runner receipt file. The printed payload binds the qualification
report to 109,303 bytes and SHA-256
`9e5c61cfc489c021155a13cdf5fecb45e2281fe88f422344dc06ce9c00420768`,
and the signed-stack report to SHA-256
`b6f3bc8de5572685d36e5029a614c0b0667e422e3c5da2cd0358e8fde7ebbafe`.

The GitHub artifact API and the completed upload log agree on:

- Artifact ID: **16783917624**.
- Name: `native-kernel-buffer-423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`.
- ZIP size: **17,539,735 bytes**.
- ZIP SHA-256: `e2e416c3a5553b34175f8a87299aa04413caf7a312de30ef611904d00ff32f1d`.
- [Artifact link](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49340737632/artifacts/16783917624).

The upload log records 6,279 uploaded files across the typed-buffer output,
signed-stack output and prerequisite producer directories. The 628 count is
specifically the typed-buffer bootstrap's artifact inventory.

This read-only collection did not download the ZIP, any compiled subject, or
the complete on-runner report/source map. Those report identities and complete
66-input/628-artifact checks are attributed to the final CI receipt and its
audited source. `source-bindings.json` independently records the exact
Git blobs, UTF-8 sizes and SHA-256 values of the 23 reviewed project inputs,
the fixed upstream commit/tree, and this collection boundary.
`evidence-inventory.json` binds every other retained file in this directory.

## Earlier failed source is kept separate

The `previous-248/` directory retains the complete log and API responses for
[run 49340341906](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49340341906),
job 151833548835, source `248b4edccf797fea7ca208a7480ec04becb58dd1`.

That job completed the ordinary qualification stage, then failed the final
source-binding receipt at 16:56:05 UTC. The nested upstream file
`.toolchain/hepta-kernel/hepta/__init__.py` was classified as a project input,
so Git was asked for that path in the main repository's HEAD and exited 128.
Commit 423908b changes only the source-classification precedence; the new run
has its own complete successful result. The old run remains an overall
failure and its partial success is not relabelled.

Its retained artifact is 16783857172, 17,540,988 bytes, SHA-256
`47690f538a9f791599e20c61ca05a7a7fc7eb9f91b7052bfc94b3e690fb5a64e`.

## Qualification boundary

This evidence establishes the dedicated typed-buffer compiler and ordinary
ABI campaign represented by its source. New-profile privileged subject calls,
guest executions, collector subject downloads and collector native executions
are all zero. Ordinary native prelink, mixed-profile composition, physical
ownership, task identity, TLS hardware snapshot/commit, default-runtime and
full HIA rewrite qualification remain false; full Linux acceptance is HOLD.

No local run is included or substituted for this GitHub run. No implementation,
compiler lock or ref was modified by the evidence collection.
