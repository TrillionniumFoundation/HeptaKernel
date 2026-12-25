# Original x86 ABI ledger: distinguish row classes from behavior

Read-only aggregation of exact main coverage at `9b451d01ff66d9fb4f7e542bda85b94380f3e7ea` (blob `3382496685d83f930d2d4d9876488c7ae7d82ebc`). The original x86_64 table records 422 unique table rows by ABI class:

| Class | Rows | In progress | Not implemented |
|---|---:|---:|---:|
| common | 339 | 33 | 306 |
| 64-only | 47 | 8 | 39 |
| x32-specific | 36 | 0 | 36 |

The native x86_64 row population includes common and 64-only (386); the complete x32 row population also requires common plus x32-specific (375), not only the 36 explicit rows. These sums are row-population metadata only, not proof of shared per-ABI semantics or independent coverage. No row is reported accepted. Native i386 and other architectures are not established by this table. Original full inventory and rewrite remain false; no syscall operations, changes, or production claims.
