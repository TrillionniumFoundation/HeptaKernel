# Linux mktime64: ordinary native qualification

The fixed HIA `native_linux_mktime64_v1` implementation passed BUILD, HOST and SAVED on the ordinary x86-64 host. Its 429 original scalar cases produced 429 native calls and 858 ordered call events. Every original output was independently recomputed with exact integers.

| Phase | Observed result |
| --- | --- |
| BUILD | Two identical 6,856-byte subject objects, one ordinary static admission gate, one export and 352-byte ABI metadata |
| Executable code | 5,758 complete bytes; original decoded body and linked code agree |
| Stack | 13,456 required bytes under the unchanged 65,536-byte bound |
| HOST | One sealed load, 429 cases/calls, scalar alignment campaign `[0]`, complete 101-byte stdout and empty stderr |
| SAVED | All 429 saved calls rechecked; zero new compiler, decoder, library load or subject-call events |
| Complete original data | 95,745-byte observations and 81,945-byte journal, retained as exact original UTF-8 Git objects |

## Integer behavior

The ABI accepts six raw u64 words and applies the pinned Linux unsigned-32 argument conversions. Month adjustment, multiplication by 367, the calendar-day sum and multiplication of the year by 365 retain the original unsigned-32 overflow rules before signed-64 time arithmetic. The return value encodes that signed time in a u64 word.

The original cases include 456 argument words above the u32 range across 91 calls, and 59 negative signed time results. Four results are exactly `-22` or `-75`; they are valid time data. All 2,574 original argument words and 429 result encodings matched the [independent integer model](host-r1/independent-mktime64-model.js). The [integer review](host-r1/root-integer-review.json) also binds every ordered started/returned journal pair. This scalar-only interface has no root-buffer or canary comparison count.

## Evidence and retained inputs

[Root qualification](root-final-review.json) and [root row map](root-row-map.json) bind all 83 unchanged source inputs, 28 original BUILD artifacts, the exact raw native observations and journal, and the three phase reports. The collector verified 136 BUILD assertions and 25 BUILD process bindings. Root verified all 28 artifact bodies or explicit prior-object reuse through 42 checks, and independently verified 62 HOST/SAVED process bindings against their complete original durable files and original start responses. All three phases retain their complete original start-response bodies.

Four common admission-gate bodies reuse the exact Git objects already retained by the arithmetic qualification. Six unique new binary Git creates have [original acknowledgements](build-r1/binary-create-receipts.json). Binary UTF-8 GET is not claimed. Report and disassembly files carrying private paths are explicitly labelled projections; the original-to-public map preserves their full original identities, and all three report projections retain 324 original numeric tokens. Complete operational records and original private text remain in retained host capsules.

The journal contains four event fields and stores its numerical results separately in the observations. An early reader assumption about a duplicate result field was corrected after inspecting the original schema; the original data and producer stayed unchanged.

## Remaining acceptance

This is the ordinary native qualification of the pinned calendar helper. The shared native runner remains at its existing Git identity. Default runtime integration, guest acceptance and the whole Linux kernel obligations remain open; no source-family, syscall or whole-system gate has been marked complete by this component result.
