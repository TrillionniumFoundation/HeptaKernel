# time64 arithmetic: ordinary native qualification

The three HIA exports for timespec64 normalization, addition and subtraction passed the original BUILD, HOST and SAVED phases. All 83 tested source files remain identical to their frozen input bindings.

## Actual results

| Phase | Completed evidence |
| --- | --- |
| BUILD | Two identical 10,936-byte subject objects; 9,067 executable bytes; three exports and 992 bytes of ABI metadata; 1,431 complete decoder rows; one ordinary admission gate |
| HOST | 2,415 cases at the original offsets 0 and 1; 4,830 calls from one sealed library load |
| SAVED | All 4,830 saved results rechecked, with no new compiler, decoder, library load or subject call |
| Original raw archive | Complete 6,529,702-byte observations and 1,016,734-byte journal; actual Git creates and full root readbacks verified |

Root independently checked signed 64-bit field arithmetic and normalized nanosecond results with exact integer arithmetic for every call. The result census is 3,512 successful results, 1,206 expected overflow refusals and 112 expected shape refusals. All 1,001,665 observed root and guard bytes match the required success or preservation behavior. Both started and returned events are present for every call, giving 9,660 complete journal events.

The ABI is [1,1,7] with four register words for normalization, and [6,6,7] with six words for addition and subtraction. Root checked the complete object, linked text, decoder bytes and three ABI records. The original stack analyzer produced the bounded call-graph accounting; root recomputed its stack formula and checked complete decoded byte coverage. The original stack policy remains 65,536 bytes.

## Evidence and publication

[Root final review](root-final-review.json), [row map](root-row-map.json) and [source bindings](source-bindings.json) bind the actual phases and every published artifact. The BUILD review has 213 root checks, HOST has 25 process checks plus full raw mathematical enumeration, and SAVED has 27 root checks.

Raw observation and journal bodies are exact originals. Public report files explicitly label private string projections and preserve every original numeric lexeme. Binary artifacts use exact base64 Git creation acknowledgements and independently verified original bytes; they are not represented as UTF-8 fetches. Original private records retain their 0600 modes; repository artifact entries use Git mode 100644.

One derived report-identity field in the initial BUILD review and executed HOST release used 0644 instead of the original 0600. The actual report and execution preflight used 0600 throughout. The corrected BUILD review is retained alongside an explicit link to the unchanged historical release; no original execution record was rewritten.

This closes this arithmetic component's ordinary native qualification. Guest execution and default runtime integration remain open. All 659 source-family, 422 syscall and 17 whole-system gate states remain unchanged; both complete-inventory and complete-rewrite flags remain false.
