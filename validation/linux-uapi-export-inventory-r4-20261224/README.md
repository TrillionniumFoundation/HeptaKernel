# Cumulative actual UAPI export inventory, revision 4

All twenty-one original fully target-bound export requests from four immutable evidence scopes, with native UML routing to x86 and PA-RISC64 routing to PA-RISC.

- distinct generated inputs: 58
- distinct header contents: 1443
- distinct installed paths: 1121
- distinct physical source paths: 1387
- installed memberships: 21034
- original export requests: 21
- paths present in every request: 987
- paths with multiple actual header contents: 46
- physical architecture directories: 18

No syscall execution/full runtime ABI. Original Xtensa exact core and Hexagon original v2 target qualifications remain HOLD; no config-derived qualification is substituted for the actual export.

Replay: `python3 validation/linux-uapi-export-inventory-r4-20261224/replay.py`.
