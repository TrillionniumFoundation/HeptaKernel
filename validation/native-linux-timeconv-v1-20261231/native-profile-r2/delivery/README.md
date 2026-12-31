# Complete timeconv native evidence

The byte capsule was packed successfully and restored into a fresh sibling directory. All **971 original regular files (90,594,095 bytes)** matched their recorded bytes and modes. The seven qualification reports are retained unchanged.

| Operation | Actual result |
| --- | --- |
| Pack | BYTE_CAPSULE_WRITTEN; exit 0 |
| Fresh restoration | BYTE_RESTORE_PASS; exit 0 |
| Compressed stream | 29,116,282 bytes in four ordered parts |
| Uncompressed tar stream | 91,525,120 bytes |
| Restored original files | 971; 90,594,095 bytes |
| Qualification rerun during preservation | None |
| New compilers, decoders, source VM calls, tests, target calls, target library loads, or guests during preservation | 0 |
| Original campaign paths opened or written by restoration | False |

The capsule retains the 157 frozen source files, 43 qualified tool files, seven external inputs, all 355 original build-output files, the complete nested native-run output inventories, preparation and review history, and full captured requests, process records, stdout and stderr. The archive member manifest defines the exact allowlist.

## Downloaded-file identities

Place these four files in the same directory as `capsule.json`, `members.json`, and `seal.json`. Preserve their order and names.

| Part | Bytes | SHA-256 |
| --- | ---: | --- |
| [complete-evidence.tar.gz.part0000](complete-evidence.tar.gz.part0000) | 8388480 | `47d6ca5a32fad53611484cd93c52b2414aabbefddc5470e7485e5a979ad0b499` |
| [complete-evidence.tar.gz.part0001](complete-evidence.tar.gz.part0001) | 8388480 | `4d5ec7069523bc2dbccc6e7cad413f227a6c30bf7967291e8821f200417a5534` |
| [complete-evidence.tar.gz.part0002](complete-evidence.tar.gz.part0002) | 8388480 | `307a60ca1645ff0d4ae19eb51c15367778192ecc6d0d71ff39e1517a0ccd5560` |
| [complete-evidence.tar.gz.part0003](complete-evidence.tar.gz.part0003) | 3950842 | `fdb2db1c33d17c99ad9c16e51adb730ce1b38ea90a6f67944c9adc9861cf43a4` |

The complete gzip stream SHA-256 is `4f431e8c1b8971384e8c1f49c1342c84c68969c48c7490a8aaf89d96bd4bbb1a`; the complete tar stream SHA-256 is `e7ea627b4eba62ebe981874fea8c0f31b7f1e325f8cb44139d42659fad7cbf2e`. Each part also has its Git blob identity in [capsule.json](capsule.json). The [upload receipt](upload-receipt.json) contains the completed responses for all four uploads. [Full remote byte readback](remote-byte-readback.json) passed for all four parts at commit `565451c15aa2497c57cc9163e019a4a7bfdd5d5a`: 83 complete transport ranges, 29,116,282 decoded bytes, and all four SHA-256 and Git blob identities matched. The complete stream identity is bound by these identical ordered parts; this readback did not independently rehash their concatenation.

## Reproduce the byte restoration

Use the published [reader source](../preservation-tools/readback_timeconv_native_evidence_v1.py), whose SHA-256 is `504e2d65224b567b0f95cae07059d44e95ebcaf2fc9a6a11bc6570583c5b1ddc`. From this delivery directory, choose a new, nonexistent destination:

```sh
python3 -I -S -B ../preservation-tools/readback_timeconv_native_evidence_v1.py \
  --capsule "$PWD/capsule.json" \
  --capsule-sha256 533b0822ff65d84b180c0d61de138b62e326e776fb3a09bb44cc014b383620b2 \
  --output /tmp/heptakernel-timeconv-restored-review
```

This reads and validates the saved files without loading the native libraries, rerunning qualification, or writing to original campaign paths. The preserved scope is regular-file bytes and modes. Owner identities, timestamps, ACLs, hardlink topology, empty-directory inventories, and process state are outside that scope.

## Recorded results and preparation history

- [Pack report](report.json)
- [Fresh-restoration report](byte-restore-report.json)
- [Complete member manifest](members.json)
- [Restored-file identities](restored-files.json)
- [Final sealed inputs](seal.json)
- [Pack outer process record](../captures/byte-pack-r2/process.json)
- [Restoration outer process record](../captures/byte-restore/process.json)
- [Final packer source](../preservation-tools/pack_timeconv_native_evidence_v1.py)
- [Independent callback-correction review](../preservation-tools/packer-callback-review.json)

The first pack invocation exited 1 before creating its output directory because a metadata loader callback received an identity row where it expected a path. The final packer changes that callback to pass the row's path and expected identity. The original failure, all five raw request/process/stream files, the exact source change, independent review, and prior seals remain preserved. The later pack and restore results above are their actual completed executions.

Files named `prepared-preservation-guide.md` and `prepared-source-delivery-manifest.json` under `preservation-tools/` are historical preparation records. The final packer identity, final seal, and completed reports here describe this delivered capsule.

This preserves the finite native calendar-conversion qualification. Default kernel adoption and full Linux acceptance remain unchanged.
