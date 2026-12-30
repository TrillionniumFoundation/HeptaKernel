# Linux UCS-2 comparison: completed source qualification

The HIA implementation preserves the fixed Linux ucs2_strncmp unsigned16 comparison: exactly -1/0/+1, complete u64 count, first mismatch/NUL termination, and independent bounds for each source view. Missing required units return the declared adapter refusal.

## Actual results

| Observation | Result |
| --- | ---: |
| Frozen R2 source files | 13 (230,918 bytes) |
| HIA source | 4,764 bytes; 3 functions; 15 blocks; 66 instructions |
| Malformed author refusals | 28, including 20 independent typed-parser refusals |
| Ordinary interpreted calls | 1,951 |
| Wrong-template witnesses | 3 |
| Same-allocation calls | 8 |
| Actual shared-backend alias calls | 16 |
| Total interpreted calls | 1,978 |
| Attempt/return events | 3,956 |
| Separate caller updates | 3 |
| Independent literals | 34 ordinary, 2 metadata, 16 aliases |
| Unique lossless load traces | 458 (84,845 compressed bytes) |

Author job 1a2c55b7aa3-49c7-1d601 and source campaign 1a2c55cc82f-49c7-1d629 both returned zero with complete stdout/stderr. Observed per-call maxima were 45,080 interpreted instructions, 4,096 byte loads, relative offset 2,047 and depth three. Stores were zero. Symbolic bounds remain 64*(P+1)+128 instructions and 4*P loads, where P=min(count,left_length/2,right_length/2), with zero loads on metadata refusal.

## Readonly sharing

The fixed disjoint.v1 profile permits read/read sharing. R2 removes the unexecuted R1 preparation's unnecessary disjoint-root restriction. HIA arithmetic, original Linux files, source lock, original literals, model core, 10,044-byte typed-parser region and 3,019-byte instruction dispatch remain byte-identical.

Each of the 16 alias cases passes one actual Allocation/bytearray to both logical views. Each view retains its own offset and length. Trace tags identify logical views, with separately recorded physical identities and complete deduplicated before/after storage. Cases cover same-base and both overlap directions, full u64/high-32-bit counts, zero count, early NUL, odd offsets, short logical views with additional backing bytes, and metadata refusals. All preserve the entire shared backend. Resident bytes outside a logical view never extend it.

## Retention and scope

The unmodified author, source and preflight reports and the root review are published under validation/native-linux-ucs2-compare-v1-*.json. Exact integer lexemes in actual reports are preserved.

The complete 789,665-byte call journal, 899,376-byte event journal and per-load trace files remain in the qualification workspace; their identities are in the reports. This source publication does not claim those local journals are Git-published.

This is typed Python source qualification. Original-C, HIA/C compiler, native-target, decoder and guest calls are zero. Original-C alignment bridging, native stack measurement, kernel callers and default adoption remain open. Full Linux acceptance remains HOLD. All five stopped streams remain stopped.
