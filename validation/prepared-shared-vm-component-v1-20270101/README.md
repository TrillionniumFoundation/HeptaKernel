# Prepared shared VM component — retained native evidence

This publication binds the real prepared VM frame, its complete VFS fallback,
the prepared cold caller and the original physical terminals. The component
passes its actual ordinary VFS admission and complete native text, metadata,
relocation and stack checks. Root independently repeated the saved component
verification after the original build.

| Check | Observed result |
| --- | --- |
| Complete native component | 49 objects, 56 unique exports, 73 rel32 bindings |
| Original VFS native gate | 32 objects, 70 ABI records, 47 relocations |
| Public frame including VFS fallback | 118,624 / 262,144 bytes |
| Prepared cold caller | 60,304 / 65,536 bytes |
| Current source inputs | 332 |
| Component artifacts | 345 |
| Subject native calls, privileged execution and guests in this stage | 0 |

The five entry bounds and full composition are described in the
[component contract](../../docs/native-disk-init-prepared-shared-vm-component-v1.md).
The original three-times-depth policy and 4,096-byte reserve are unchanged.
The real privileged terminal objects occupy separate pages so that the later
host campaign can disable execution without replacing their instruction bytes.

## Files

- `summary.json` records the component counts, entry bounds and archive digest.
- `manifest.json` retains every original absolute path, byte length, SHA-256
  and POSIX mode.
- `native-evidence.tar.xz` contains the component build, exact retained
  runtime105 inventory, prepared-cold dependencies, compiled frame and compiler
  profiles, source snapshots, original reports, gate buffers and complete ELF.
- `archive-verification.json` records a complete archive byte/mode readback.

Archive members use relative paths under `roots/`. Packaging preserves the
original report paths and installs no files at those absolute locations.
Semantic replay requires the original readers' inputs at their recorded paths;
the complete archive integrity check can be run directly:

```sh
python3 -I -S -B tools/package_task_pair_image_apply_v1.py \
  --verify-archive validation/prepared-shared-vm-component-v1-20270101/native-evidence.tar.xz \
  --manifest validation/prepared-shared-vm-component-v1-20270101/manifest.json
```

The ordinary admission library ran during construction. The mixed component
was retained without being loaded in this static stage. The final image's
boot, fault, syscall and callback stacks and actual guest behavior have their
own qualification records. Default-runtime adoption is unchanged and full
Linux acceptance remains **HOLD**.
