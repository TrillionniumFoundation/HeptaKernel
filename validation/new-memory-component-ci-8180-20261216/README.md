# ELF accounting and brk preflight CI evidence

Both original component workflows completed all 19 job steps successfully. Their log receipts were compared with the receipts independently downloaded in the original GitHub artifact archives. The complete artifact inventories and every saved source, compiler, and tool snapshot were rehashed. The archive SHA256 values matched the GitHub artifact metadata.

| Component | Source commit | Run | Job | Source inputs | Compiler inputs | Saved artifacts |
|---|---|---:|---:|---:|---:|---:|
| ELF accounting | 6b9906981fa80ff82287fc8769d16dbf447d8fcb | 49777488635 | 153351795019 | 20 | 43 | 74 |
| brk preflight | 005752efc0d7852be38e81b2ce5db5c955ac35d3 | 49779073281 | 153357265409 | 13 | 26 | 50 |

Each job performed two empty-PATH compilations through the original released HIA compiler and statically linked the unchanged original object. No component entry, shared library, privileged path, or guest was executed. These receipts qualify the source commits listed in the table. They do not qualify the later verified-Python-source loader change or runtime integration.

The ELF record captures separate file-backed data and memory extents for the existing fixed ET_EXEC layout. The brk preflight preserves the fixed Linux minimum-address check and unsigned RLIMIT_DATA arithmetic before later allocation decisions. Physical heap enforcement, process resource ownership, synchronization, live syscall behavior, and complete Linux acceptance remain open.

The full original reports and logs are retained in the component ci-qualification directories. The accompanying recovery readback also documents restored data and mmap CI inputs used for new local regressions after the executor reset.
