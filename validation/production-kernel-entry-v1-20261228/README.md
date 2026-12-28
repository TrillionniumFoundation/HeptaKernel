# Production kernel entry: complete retained delivery

This delivery binds the versioned default `make` entry to the 102-object
anonymous-configuration kernel. See [the entry guide](../../docs/production-kernel-entry-v1.md)
for fresh builds and the separate guest execution command.

## Recorded results

| Operation | Retained result |
| --- | --- |
| Fresh bare `make` | Five stages complete: restore thirteen compiler profiles, build runtime101, execute the configuration qualification, independently replay it, and compose runtime102. |
| Cached bare `make` | Verifies completed output with `rebuilt=false`. All 26,533 original files retain their size, mode and SHA-256; zero new files. |
| Final merged Makefile | A separate bare-`make` adoption verifies the completed composition, records its external report and zero stage commands, and preserves the parallel V7 include. |
| Entry process controls | Three actual fixtures pass; both owned child processes are stopped. Twenty changed pipeline invocations are rejected. |
| Final CI source | Eight shell blocks and two embedded Python blocks pass local syntax checks. Both event filters include the documents present in the actual source closure. |
| Production guests | The separate [complete 24-case delivery](../production-anon-config-runtime-v1-20261228/README.md) passes 696 syscall entries and 696 returns on byte-identical ELF64/ELF32 images, with strict saved aggregation. |

The fresh and cached entry reports bind Makefile SHA-256
`ff8f3c4ce715228a20776ee9f82c65a0a9c90cc88e7ae4a46d213cbd91ed6e66`.
Final adoption binds the merged Makefile SHA-256
`0115cd0508e544b8b31b16dcd0b41a56aa7f5f8b0410dc43e3478a90a46be493`.
The original source snapshots and reports are retained separately. Source
changes invalidate a saved entry report; the entry guide explains fresh
output and explicit adoption.

## Kernel identities

| Image | Bytes | SHA-256 |
| --- | ---: | --- |
| ELF64 `guest.elf` | 2,533,288 | `12c1c601c3e5b2a23c72d841659a74e69bd70ce4dd60dbd539c08d8eaba5d4d3` |
| ELF32 `guest32.elf` | 2,527,876 | `f6bdb37707dc72d998ced5b4214908bee99e2f6f8b5f5713db867caf979586ae` |

These are the fresh default images, the adopted images, and the independent
runtime102 v4 images used by the retained production campaign. The composition
retains all 101 original native text bodies and metadata, the new HIA owner,
complete initial-state binding and four actual final-image stack proofs.

## Complete archives

| Published files | Members | Original payload | Archive bytes |
| --- | ---: | ---: | ---: |
| `complete-fresh-build.tar.xz.part-000` through `part-007` | 26,533 | 928,396,813 | 7,039,792 |
| `entry-controls-and-adoption.tar.xz` | 237 | 3,869,561 | 185,332 |

The complete fresh archive retains every regular file in the successful
output, including raw objects, qualification outputs, source snapshots,
reports, logs and both images. Its independent full member index is
`complete-fresh-build-manifest.json.xz`; `complete-fresh-build-index.json`
records part and report identities. The tar uses content-grouped member order
to compress duplicate bytes while preserving every original logical file.
Every member was reread and compared with the original bytes and mode.

Reassemble the fresh archive from this directory:

```sh
cat complete-fresh-build.tar.xz.part-000 \\
    complete-fresh-build.tar.xz.part-001 \\
    complete-fresh-build.tar.xz.part-002 \\
    complete-fresh-build.tar.xz.part-003 \\
    complete-fresh-build.tar.xz.part-004 \\
    complete-fresh-build.tar.xz.part-005 \\
    complete-fresh-build.tar.xz.part-006 \\
    complete-fresh-build.tar.xz.part-007 > complete-fresh-build.tar.xz
sha256sum complete-fresh-build.tar.xz entry-controls-and-adoption.tar.xz
```

Expected SHA-256 values:

- Fresh archive: `ca60bf0731dc035f69b173c567a1007b83e4431da32a48df67a87813fafdb035`.
- Controls and adoption: `ffe0f3b8e481b4e9ef44ebb4adf94d8af28dcd1d49b945f87b3df50b7c1296da`.

The controls archive has an uncompressed independent index,
`entry-controls-and-adoption.index.json`. Its internal `scope.json` names
thirteen complete selected directories and the selected durable job records.
It includes the complete process and invocation control outputs, before/after
Makefile comparisons, preservation of the parallel changes, final adoption,
source snapshots and CI syntax evidence.

The initial fresh build failed when shared temporary storage was full. Its
root report, stdout/stderr and complete entry source snapshots are retained
as selected diagnostics; its partial runtime101 and toolchain directories
remain on the execution host and are outside this controls archive. Earlier
process-check attempts and a failed syntax-checker extraction are also kept
under their original identities. The final temporary-directory and process
fixes are exercised by the successful fresh build and controls.

Reports preserve their original absolute paths. These archives are complete
evidence for their stated scopes; fresh builds use the documented entry and
admitted capsules. Archive transport verification does not imply that
rewriting embedded absolute paths preserves report validity.

## Acceptance scope

The 24-case anonymous-configuration production suite is separate from the
retained 83-target fault-controls workflow. A build report records
`runtime_qualified=false`; runtime execution and saved aggregation have
separate reports. Whole-Linux acceptance remains `HOLD`.

The new production-entry workflow's local syntax result does not establish a
hosted run. The separately published portable-toolchain workflow has its own
[successful Actions run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52251680644)
for commit `dba08b68f38df6834d6e57f26bd5e051ce0cfd26`.
