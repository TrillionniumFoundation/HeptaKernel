# Original Linux configuration stack crosswalk: cross4 metadata only

Twelve original evaluated profiles from exact #436 `3615829b`, with matching raw initial/cold `.config` and `auto.conf` SHA-256 (48 reads) and nine exact pinned upstream headers. No target was compiled, booted, or executed. Two read-only result files are byte-identical SHA-256 `2ec276ca1cb662cfd10ffc317abee6cdacb65a370ded8c91447136560977668d`.

| Original configured architecture | Defconfig | Allnoconfig | Allmodconfig |
|---|---:|---:|---:|
| parisc64 | 32 KiB | 32 KiB | 32 KiB |
| openrisc | 8 KiB | 8 KiB | 8 KiB |
| nios2 | 8 KiB | 8 KiB | 8 KiB |
| microblaze | 8 KiB | 8 KiB | 8 KiB |

These are task-stack source formulas only; all other domains left null because not established in the selected source. They do not mark any actual target stack, target ABI, or candidate as passing/failing. The previously qualified 16 KiB ordinary host guard with 4 KiB reserve is unchanged. No full Linux claim or production change. See the exact config and header hashes in `report.json`.
