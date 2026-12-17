# Per-CPU counter compare: original source-model campaign

## Delivery state

This is an unexecuted campaign source package for the frozen two-export HIA component `98ed4ffda574db32ef7db56fb673da158de340f7`. The driver is `tools/check_linux_percpu_counter_compare_source.py`. Preparation used complete original-byte reads, fixed JSON metadata, literal text replacement and integer reasoning. It did not parse Python AST, enumerate fixtures, invoke an oracle, load the HIA model, compile HIA, run CI or change refs.

The original model remains `17640f77dd5ccaeb1a67042ca2006145cf1b286d`. Its full verified Python bytes, parser, Machine methods, view-contract checks and limits are unchanged. A later authorized campaign would call only the two public exports on ordinary guarded bytearrays. This package has no actual case inventory, trace, result or execution count.

## Exact source and original C relation

The source ABI is `b7ca0f5169ef55c31980195b1c1b729415f45bce`; the configuration map is `02be3657ee89c693091f4635bb062144b58913af`; the original source relation is `0d5fc98515bafbdef6d73b84b42d5a62df5f870b`. The fixed independent HIA source review is `3ecb61eb29571effffc7573f657ab7feaa6f58ef`.

All 14 original relation inputs, totaling 317,834 bytes, were read completely. They include Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and the exact `include/linux/cpumask.h` blob `4c8bb6953107d195916eaaa9c6b975298ffb51f2`. That header declares `num_online_cpus()` as `unsigned int`, or defines it as `1U`. The original signed32 batch therefore participates in an unsigned32 multiplication before promotion for the signed64 comparison.

The campaign preserves the distinction between the two exports:

| Export | Captured input | Complete output |
| --- | --- | --- |
| `native_linux_percpu_counter_compare_plan_snapshot` | 32 bytes: rough signed64 count, rhs, batch word, CPU-count word | 16 bytes: route and signed comparison bits |
| `native_linux_percpu_counter_compare_exact_snapshot` | 16 bytes: precise total or UP count, and rhs | 8 bytes: signed three-way comparison bits |

Status 1 means a wrong exact shape and causes no content load or store. Status 0 requires the complete output. Every successful input word is read before the first output byte is written. The input and mutable output views must remain disjoint; the six alias attempts are caller-contract refusals before source entry, not HIA status-1 returns.

## Independent numeric oracle

The oracle interprets the complete count and rhs bit patterns as Python signed integers. It does not copy the HIA xor-ordering transform, use its read/write helpers or dispatch HIA statements.

For the plan, let C and R be those signed integers:

- P is the product of the batch and CPU-count low32 values, reduced modulo 2^32.
- D is the signed64 interpretation of (C−R) modulo 2^64.
- M is Python abs(D), except D=S64_MIN keeps the negative S64_MIN value required by the explicit wrapping projection.
- The rough path is available only when M>P. Equality requests a precise sum.
- A rough result is route 0 with +1 or −1 according to direct signed comparison of C and R.
- Otherwise the result is route 1 with a zero placeholder.

Route 1's zero is never equality. The actual SMP caller must obtain the original raw `percpu_counter_sum` value and call exact with the preserved rhs. A positive-clamped sum would be a different input. This campaign tests the two closed projections separately and does not perform or qualify that live fallback.

The exact oracle computes `(count > rhs) - (count < rhs)` directly with Python signed integers and encodes −1, 0 or +1 modulo 2^64. It is also the numeric projection used by the original UP caller, which ignores batch and CPU count.

Only the batch and CPU-count upper32 halves are ignored numerically. All of their bytes are still read. Every count and rhs bit, including both upper32 halves, remains significant. The original C subtraction and minimum-negation behavior outside the representable nonminimum difference domain remains OPEN; no original target compiler or live configuration is authenticated here.

## Frozen finite recipe

The following numbers are static cardinalities of the source recipe. The recipe has not been enumerated.

| Domain | Success-shaped cases | Shape-refusal cases | Ordinary total |
| --- | ---: | ---: | ---: |
| Plan | 1,341 | 73 | 1,414 |
| Exact | 743 | 50 | 793 |
| **Combined** | **2,084** | **123** | **2,207** |

Three overlapping-view arrangements are added for each export: same start, one-byte tail overlap and one-byte head overlap. Thus a complete future campaign would have 2,213 attempts, 2,213 saved trace rows and 4,426 ordered start/return/refusal ledger records. The original maximum remains 3,000 ordinary cases.

The recipe includes signed-boundary count/rhs pairs, single-bit and complement patterns in every input word, thresholds just below/equal/above the unsigned32 product, product wrap at 2^32, negative signed32 batch patterns, zero products, full-width mixed words and output buffers initialized with several different fill bytes. It explicitly covers wrapped differences and S64_MIN differences that require fallback.

Batch and CPU-count high halves vary independently while their low halves remain fixed. Exact comparisons separately hold low32 equal while changing high32 and sign bits. Wrong input/output shapes include one-or-both-invalid pairs and wrong outputs paired with arithmetic edge inputs, so the expected result remains a no-access refusal. The original deterministic integer generator and guard machinery do not authenticate any real observation.

## Complete access, guards and original receipts

The original guard width is 32 bytes on each side. Every ordinary attempt records the entire readonly and mutable allocations before and after the call, including payloads and guards. The complete readonly allocation must remain unchanged. Every accepted output byte must equal the independent oracle, and every output byte must be written once.

Expected accesses use the original hash format `kind:label:absolute_position:value\n`. Plan reads bytes 0–31 in word order 0, 8, 16, 24, then writes all 16 output bytes. Exact reads bytes 0–15 in word order 0, 8, then writes all eight bytes. Refusals and aliases expect no payload accesses.

The receipt checker is a fixed numeric table for this frozen source. It does not parse or evaluate HIA. It compares complete function, block, operation and branch counts, read/write counts, written positions, access hash, loans, maximum depth and steps against the original model's receipt.

The original tick rule counts one tick for each function entry, block entry, body operation and terminator. The unchanged read helper takes 139 ticks per word and the write helper 131. The resulting formulas are:

| Path | Expected original ticks |
| --- | ---: |
| Wrong shape | 13 |
| Plan | 864 + 2N + 6F |
| Exact count greater than rhs | 437 |
| Exact count less than or equal to rhs | 440 |
| Alias refusal before entry | 0 |

N is 1 when the wrapped signed difference is negative; F is 1 when the strict rough guard succeeds. The plan formula follows 7 function entries, 120+F block entries and 617+2N+4F body operations. The exact formula follows 4 function entries, 61+Q block entries and 311+Q operations, where Q is 1 for count≤rhs. Shape uses one function entry, two blocks and eight operations.

The largest expected call uses 872 ticks at depth 2. The original per-call limits remain 2,000,000 ticks and depth 32. The source still has four functions, 27 blocks, 93 typed statements, one unit statement, 27 terminators, nine local call sites and no imports. Only the original parser may later validate these facts during an actual run.

## Fixed files, preservation and limits

The driver binds 24 dependencies totaling 494,424 bytes: the current HIA/source metadata and all 14 original references, the original model, the independent HIA source review and original read campaign. Adding this driver gives 25 source inputs and a conditional complete 30-file output:

- 25 complete input snapshots;
- `case-inventory.json`;
- `cases.jsonl.gz`;
- `attempt-ledger.jsonl`;
- `trace-record-index.json`;
- `report.json`.

The input catalog supplies every exact repository path, byte count, SHA-256 and Git identity, plus a materialization tree. Original JSON inputs are copied as bytes rather than parsed and rewritten.

The trace retains original per-row byte identities, complete compressed-stream readback, an independently reconstructed expected ledger, full source rereads and original failure cleanup. An unverified PASS report is removed before secondary failure inventory work. Failed in-flight allocations and the original model receipt are preserved where the original framework permits.

The original limits remain 65,536 bytes per saved line and 64 MiB for the complete uncompressed trace, as well as the original parser/function/block/statement bounds. A conservative static 24,576-byte uniform allowance for each of 2,213 rows totals 54,386,688 bytes; it does not replace either runtime limit or predict an observed size. The detailed source plan records the bounded allocation hex, receipt fields and label assumptions behind this allowance.

## Literal derivation and remaining qualification

Nine complete literal replacements derive the driver from the reviewed original read campaign `07d3ba97b118ee5e5527a475d13b1b05acf84aaa`. Their inverse recovers all 54,095 original bytes. Nineteen complete definitions remain byte-identical, including all I/O and guard helpers, the access-hash construction, original-core loader, public plan recording and ordinary-case invocation. The alias and saved-data paths change only their export labels and fixed shapes. The normal and failure framework is retained.

The source relation contains full before/after texts, not abbreviated diffs. The original model bytes, limits and Machine methods remain unchanged; no new interpreter, primitive, profile, compiler or validator is introduced.

Actual campaign counts, case inventory, trace and report remain null until a separately reviewed execution. Live CPU selection, locks, hotplug synchronization, READ_ONCE capture, default batch authority, actual sum fallback, kernel integration and counter publication remain unqualified. Full Linux acceptance remains HOLD.
