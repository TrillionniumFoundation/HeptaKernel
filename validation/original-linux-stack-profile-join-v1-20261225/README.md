# Original declared task-stack metadata: joined evaluated profile roster

Five fixed source/configuration crosswalk reports jointly cover 66 unique target-request/profile pairs: 21 stock target requests ×3 profiles, plus three explicit Hexagon v60 profiles (not stock qualified). The new ARM32/cross3 component independently verified 21 initial/cold configuration pairs and 19 exact original public header blobs, with no target invocation. The combined receipts contain 264 config/auto.conf hash reads. Joined report byte-identical twice SHA-256 `4fb286f126c685577e1e22235cf5ec4a9c3714df698b8f183fda6c31283e0bef`.

| Declared original task stack size | Configuration profiles |
|---|---:|
| 4 KiB | 3 |
| 8 KiB | 30 |
| 16 KiB | 23 |
| 32 KiB | 9 |
| 64 KiB | 1 |

33 profiles have a smaller source-declared task stack than the existing 16 KiB ordinary host test, 23 have equal nominal size, and 10 have larger. PowerPC def/allmod and SH def have source-declared task size less than the particular configured page size; this is recorded rather than reinterpreted as actual allocation or a boot outcome. Separate domain sizes are retained only where already source-derived in an individual receipt. The 66 profiles are not 66 actual kernel targets tested; there are zero target-stack acceptance claims. Actual caller/IRQ/exception reserve and architecture/ABI behavior remain separate. The ordinary host gate is kept unchanged, no real kernel execution or full rewrite claim. No main or production changes.
