# Ownership v2 prepare: complete native evidence

The qualified four-object graph passed **504 production calls and two compiled
controls**. There were 66 successes and 438 refusals. The unchanged standalone
stack rule requires **65,104 / 65,536 bytes** across 73 reachable functions.
Independent saved replay passed with zero new native, compiler or admission
calls. These results establish ordinary CANDIDATE metadata only: physical
grants and actual boot authority binding remain zero.

`native-evidence.tar.xz` preserves 832 original files totaling 15,470,246 bytes.
The original full inputs, outputs, guards, pointers, execution journals, compiler
streams, native objects, source, tool identities and failed attempts are retained.
Every original path, byte count, SHA-256 and mode is in `manifest.json`.
The archive was read back in full both remotely and in the local workspace.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete capsule | 846,492 | `36b49fd9229425494c54bf437aa23cba750783ed38a51dd48a91713d32ab1611` |
| Original qualification JSON | 1,755,859 | `9d624366d539c12fdbc9a5614f026b96bbc9d07f23e2cd009e4a4d050d7ecda6` |
| Manifest JSON | 354,002 | `6ddff54bf520a496a0d23b3d494fac5068ab1d1f774038b78f79657deda3752f` |

`qualification-report.json.xz` and `manifest.json.xz` are lossless copies of
the corresponding original JSON. The complete original report is also inside
the capsule. To verify every archive member without restoring absolute paths:

```sh
python3 -I -S -B tools/package_task_pair_ownership_v2_prepare.py \
  --verify-archive validation/native-task-pair-ownership-v2-prepare-20261222/native-evidence.tar.xz \
  --manifest validation/native-task-pair-ownership-v2-prepare-20261222/manifest.json
```

`attempt-history-r1.json` and the original log observations distinguish a
helper import failure, an SSA authoring rejection, eight diagnostic compilations,
an observer-order refusal and the Disjoint graph's 68,224-byte stack rejection.
None reached a native subject call. The final Compact source changes only the
profile header; its HIA function body matches the corrected Disjoint draft.
The Compact compiler and original three providers retain their released hashes.
Earlier attempts are not merged into the final 504 + 2 campaign.

This capsule does not qualify physical grants, default-runtime integration,
legacy revocation, a complete boot stack or a new ownership transition.
The privileged boot adapter must establish those independently. Full Linux
acceptance remains HOLD.
