# LP64 jiffies-to-units integration qualification

The twentieth ordinary component, jiffies_to_units_hz, passed all 184 shared source controls in original job 1a2a4baca13-d253-15df7. Its eight candidate files derive from qualified parent f87658708f2ee368b5d2b6bfb87e1f5c5ebc69f9.

## Public value contract

| Export | Record | Successful result |
|---|---|---|
| native_linux_jiffies_to_msecs_hz_v1 | [1,1,7] | u32 milliseconds, zero-extended to eight bytes |
| native_linux_jiffies_to_usecs_hz_v1 | [1,1,7] | u32 microseconds, zero-extended to eight bytes |
| native_linux_jiffies_to_nsecs_hz_v1 | [1,1,7] | narrowed microseconds multiplied by 1,000 |

Each entry has four flattened words, raw u64 status, effects 12 and contract 1. Three records occupy 992 metadata bytes. Shape or normalized-HZ refusal preserves the complete output allocation. Full raw input words and all eight output bytes are retained.

Linux LP64 narrowing remains explicit: multiplication wraps at u64 before division; milliseconds also wrap their rounding-bias addition before division; milliseconds and microseconds then narrow to u32. Nanoseconds use the already narrowed microsecond result. One tick at HZ 13 produces 76,923,000 nanoseconds. Maximum u64 ticks at HZ 2,000 produces zero milliseconds.

## Actual source result

The 283-input inventory, its saved copies and both original parent trees retained exact bytes and modes. Forty project modules were recorded. All 169 previous methods remain, with fifteen current-component checks added. Complete inverses cover every shared-source edit. The original source26 and adapter16 suites were not repeated.

The new group recorded 328,968 synthetic full-root observations from 41,121 cases at eight offsets, including 936 refusals. Complete root spans total 25,130,916 bytes. These are source-model observations with synthetic addresses. Compiler, decoder, gate, subject load/call, privileged and guest executions are all zero. Native qualification remains a separate stage.

The frozen candidate guide retains its historical bytes. [The source evidence README](../validation/native-linux-jiffies-to-units-hz-integration-20261223/source-r1/README.md) records complete reports, original process streams, exact input identities and raw files awaiting archive. Root's independent actual review is bffc6ea680b49c05ad78f478038d6fa0061b410d.
