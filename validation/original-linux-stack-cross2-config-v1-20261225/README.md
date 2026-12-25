# Original Linux stack formula crosswalk: cross2 targets

12 original evaluated configuration profiles, 48 actual initial/cold .config and auto.conf identities all match pinned #436 `3615829b`; eight exact public original header Git blobs/SHA. Two independent read-only reports equal SHA-256 `57331dc78709da4c946ecf583a62fc406858b321c9f49cc2fdd005083bccfdaf`. Deliberately wrong one-byte summary identity refuses before output.

| Original profile | defconfig | allnoconfig | allmodconfig |
|---|---:|---:|---:|
| PowerPC | 32 KiB | 8 KiB | 32 KiB |
| s390 | 16 KiB | 16 KiB | 64 KiB |
| MIPS | 8 KiB | 8 KiB | 8 KiB |
| LoongArch | 16 KiB | 16 KiB | 16 KiB |

The listed values are source-derived task stack declarations under the exact observed configurations. No target compile, boot or execution; no actual stack qualification, reserve, or other domain inference. No ordinary gate change or full Linux claim.
