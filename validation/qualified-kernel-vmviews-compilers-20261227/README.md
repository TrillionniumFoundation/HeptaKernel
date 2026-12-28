# Complete kernel and VM-views compiler restoration

This capsule restores the two complete original compiler profiles needed by
the anonymous bitmap coordinator. It closes the missing 138 VM artifacts
and three kernel B1/B2/B3 images without regenerating qualification reports,
rebuilding compilers, copying a repository lock, or weakening either original
validator.

Source archive verification, cross-host byte transfer, fresh restoration and
both unchanged original validators passed. The restored profiles also
supported the separate eight-object native component gate. Physical guest
execution is recorded by its own campaign; this receipt does not claim it.

## Complete preserved inventory

| Profile | Regular files | Uncompressed bytes |
| --- | ---: | ---: |
| kernel | 2,491 | 40,080,310 |
| vmviews | 555 | 23,246,114 |
| Total | 3,046 | 63,326,424 |

The VM directory contains all 553 original report artifacts plus the unchanged
`report.json` and original `candidate-lock.json`.
The original candidate lock was present in the thirteen-profile archive:
63,954 bytes, SHA-256
`485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8`.
No metadata substitute was needed.

Every selected member was checked against the original archive manifest for
size, SHA-256 and POSIX file mode. The filtered archive was read back in full.
On ai395, upload commit checked full size/SHA, and independent SHA-256 and Git
blob identities matched the source bytes. Restoration checked the complete
archive before writing, copied each file individually into a fresh external
directory, restored its original mode, and re-read every resulting file.

| Published input | Bytes | SHA-256 |
| --- | ---: | --- |
| `qualified-kernel-vmviews.tar.xz` | 1,408,100 | `036e9f85bc276cbdaeba65db0759bedef51bce4a2ddb936df605477f789584bd` |
| `manifest.json` | 1,523,527 | `fee0a7ca6734dd29fa4526ff934a7806711a97f511f653baacd0dc33c8e02f43` |

The source was the original 18,824,172-byte
`HeptaKernel_Qualified_Compilers13_20261221_279157.tar.xz`,
SHA-256
`fc58a5ef1121a36c8f0a3ceacc1b63bc56719319257e637c578dc6261963fd9d`.
Its archive manifest was 5,983,568 bytes with SHA-256
`3a17b1f20fc795ff5b8f161fae8310d3298e7608ee4a8c12801b7b90459b55bd`.
The original thirteen-profile archive and all qualification reports remained
unchanged.

## Portable CI restoration

Include this validation directory plus `tools/` in the checkout.
For downstream original validators, retain their existing source closure
in `src/`, `tests/`, `tools/`, `arch/` and
`compatibility/`.

Run from the repository root. Use an absolute, fresh output directory outside
the source checkout:

```sh
python3 -I -S -B tools/restore_hia_kernel_vmviews_compilers.py --check-capsule
python3 -I -S -B tools/restore_hia_kernel_vmviews_compilers.py \
  --output /work/qualified-kernel-vmviews
python3 -I -S -B tools/restore_hia_kernel_vmviews_compilers.py \
  --verify-only /work/qualified-kernel-vmviews
```

`--archive` and `--manifest` may name other local copies, but their
complete byte identities are fixed in the restorer. The code requires both
profiles, all 3,046 members and the exact per-profile byte totals. It rejects
duplicate/unknown members, nonregular entries, unsafe names and changed
bytes/modes. It does not call tar extraction or execute compilers/subjects.
An output inside the checkout is rejected before archive I/O.

The resulting profile directories are `kernel/` and `vmviews/`.
The restoration receipt is outside both directories, preserving the VM
validator's exact artifact inventory. Feed those paths to the unchanged
`bootstrap_hia_kernel.validate_compiler` and
`bootstrap_hia_vm_views.validate_compiler` entry points used by the
native component gate.

This capsule supplies kernel and vmviews only. Existing core, views and
disjoint compilers remain supplied by their existing qualified-tool capsule;
downstream native and guest recipes must retain that separate input.

The accepted destination was
`/home/qq/heptakernel-anon-qualified-tools-20261227-r2`.
The earlier incomplete r1 directory was not modified.

## Observed qualification and downstream gate

Both original validators passed. The unchanged qualification receipt is
2,345 bytes, SHA-256
`efd767262fde38b5f067f6974c916a243fb99fbb0138a1519051a2e894e75ef3`.

The separate native component report records:

- 16 actual subject compiler invocations and one prelink-gate compiler invocation.
- Five ordinary objects and two native gate calls: positive and missing-leaf control.
- Four ordinary imports plus two real privileged imports bound in the eight-object graph.
- Both component entry stack bounds checked.
- Zero actual subject calls, privileged executions or guest executions.

Those counts retain the original report fields. They are not a physical
guest or final-image stack claim. The component report is independently bound
in `summary.json`; its full evidence belongs to the component campaign.

## Receipts and scope

- `source-integrity.json`: unchanged source-side filtering/verification output.
- `manifest.json`: every original member identity, mode and path mapping.
- `transport-receipt.json`: source read versions and destination byte/Git identities.
- `restorer-checks.json`: syntax and in-checkout-output refusal control.
- `restoration-report.json`, `restore.stdout`, `restore.stderr`: actual fresh restoration.
- `qualification-report.json`: unchanged original-validator result.
- `summary.json`: implementation, receipt and downstream report bindings.

The restoration report truthfully records that it did not execute validators;
the later qualification report records their separate success. Neither is
rewritten to change that chronology. Restoration itself credits zero new
subject compiles, subject calls or guest boots. Default runtime installation
remains false and full Linux acceptance remains HOLD.
