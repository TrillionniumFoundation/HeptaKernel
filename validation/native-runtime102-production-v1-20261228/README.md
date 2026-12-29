# Default 102-object configuration campaign

The unchanged production runner completed its complete 24-case configuration matrix, and a separate aggregate command replayed all captured cases. Both original commands exited 0. This package retains their complete input trees, actual guest dumps, execution records, reports, source snapshots and QEMU environment.

## Observed result

| Suite | Guest boots | Captured syscalls | Completed returns |
|---|---:|---:|---:|
| Runtime and early rejection cases | 12 | 308 | 308 |
| Anonymous mapping | 4 | 132 | 132 |
| Memory protection | 4 | 140 | 140 |
| Owned user memory copies | 4 | 116 | 116 |
| Total | 24 | 696 | 696 |

The matrix used the original PC and Q35 schedules under pinned QEMU 10.0.13, one virtual CPU, and the original 32/64 MiB positive and 8 MiB low-memory configurations. Sixteen boots observed the configured anonymous-memory header; eight earlier rejection cases retained the zero header. The original aggregate performed no additional guest boots.

The anonymous-memory suite observed 808 allocations and 808 frees. The protection suite observed 426 allocations and 426 frees, 56 protection transactions and 316 protected pages. The usercopy suite observed 28 positive transfers, including 6 noncontiguous two-segment transfers and 6 full-page transfers. The complete original counters are in `summary.json`.

The ELF32 boot image is exactly SHA-256 `f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae`. Its 102 objects comprise the unchanged 101-object runtime and the anonymous-header configuration owner. No uname or new exec owner has been substituted into this image.

## Qualification scope

The original reports qualify the **complete configuration production matrix**. This is the default runtime composition selected for this campaign; it has not been installed as a machine's default kernel. Whole-Linux acceptance remains HOLD. General Linux compatibility, scheduler/SMP behavior and release of the initial six frames remain unqualified.

Configuration publication is inferred from the bound code and actual resulting state; the internal configuration call itself is not directly traced. Guest memory and registers were not modified by the observer. QMP observation and termination remain external.

The original runner retains the original case and observation functions. Its own report correctly records `original_main_functions_executed=false`: it calls the retained case functions through the 102-object provider rather than invoking the old 101-object command-line mains.

## Retained artifacts

`archive-parts.json` identifies four ordered parts of the 32,373,520-byte compressed capsule, assembled SHA-256 `8a8696a306e3fb1698f49a8c202d61d7223a999ce34aa92605ddbcd8fc43ba58`.

The capsule is content addressed and requires the already published dependency:

- Repository file: `validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz`
- Commit: `18350b9e122c0421acffe547db7861a9565d1346`
- SHA-256: `21c2ce3e229a035b62c4b3e0a30d3aabcbdeab0bc5d7634f527574fce37c5cd4`

Together they describe 34,958 regular-file paths and 1,571,833,501 logical bytes. The new capsule adds 1,890 distinct payloads without duplicating the base payloads. It records all 52 private QEMU symlinks, their exact original targets and resolved identities. Shared system tools outside the task directory are recorded by identity rather than embedded.

The preserved controller receipt contains the complete terminal stream and the observed process exit. Separate inner command stdout and stderr are retained. The first retention attempt rejected an incomplete dependency inventory before archive creation; its exact script and failure record are preserved. The corrected inventory includes every observer source referenced by the production reports.

## Verify the retained bytes

Run from a checkout containing this package and its dependency:

~~~sh
python3 -I -S -B tools/retain_disk_init_runtime102_campaign_v1.py --base-archive validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz --verify-parts validation/native-runtime102-production-v1-20261228/archive-parts.json
~~~

The verifier checks every archive payload, part order and digest, complete artifact manifests, frozen source identities, all 24 case identities, original execution/aggregate consistency, recorded observations, exact boot credit and controller exit. It launches no compiler, native subject, subprocess or guest.

This retention check is a byte-completeness and report-consistency check. The unchanged runner's separate aggregate is the semantic replay evidence; retention does not create a second independent semantic oracle. The original reports retain their absolute paths and identities. Replaying the original commands requires restoring those exact paths and recorded external tool identities.

`retention-acquisition.json` records the completed capture command and source identity. The full source, images, native objects, original test tools and compiler profiles required by the retained provider are in the dependency capsule.
