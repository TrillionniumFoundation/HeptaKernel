# Aggregate selected-request constructor v1

The HIA constructor creates the complete 304-byte `HAGRET01` selected-return request from a stable 1,960-byte aggregate snapshot. It validates the selected task and logical owner before writing, copies every binding at its full 64-bit width, copies all 160 frame bytes, and returns the same numeric frame address accepted by the retained selected-frame gate.

    native_task_aggregate_selected_request_v1(aggregate: readbuf, out: mutbuf) -> u64

The two view arguments occupy four physical argument words. The entry has read, write and trap effects. The complete ABI is [task-aggregate-selected-request-v1-abi.json](../compatibility/task-aggregate-selected-request-v1-abi.json).

## Admission and writes

The constructor validates exact input/output sizes, all nine aggregate consistency predicates, the complete 640/128 ledger loan, selected slot and action agreement, the selected task's RUNNING state, and logical owner phase 2 with a positive TLS generation. The ledger loan ends before the first output store. The aggregate resource checks bound the selected frame address.

On success, it writes the 18 little-endian u64 fields at offsets 0 through 136, then copies the complete selected frame to offsets 144 through 303. Every output byte is written exactly once in ascending order: 304 logical stores. The initial output contents are unrestricted and are never read as payload. The aggregate remains unchanged.

| Result | Output behavior |
| --- | --- |
| Numeric selected frame address | Complete request written; equal to the retained gate's accepted address |
| u64 representation of -22 | Invalid shape; entire output unchanged |
| u64 representation of -5 | Invalid aggregate; entire output unchanged |
| u64 representation of -11 | Unsettled selected task or logical owner; entire output unchanged |

All ordinary refusal paths precede the first store. These guarantees assume the caller supplies stable valid memory; an unexpected machine fault or a violated memory contract is outside the ordinary return contract.

## Ownership and aliasing

The caller supplies exclusive mutable ownership of the output. Its extent must be disjoint from the entire aggregate extent. Adjacent nonoverlapping views within one backing are valid, and byte views may be unaligned. The frozen SOURCE VM refuses overlapping or readonly output arguments before entering HIA. Native callers must honor the disjoint-view ABI; this function does not add a dynamic native pointer-overlap guard.

The caller may publish or lend the completed request after the constructor returns. It retains responsibility for the aggregate's protected physical origin, installed CR3/TLS and frame mapping, serialized task selection, and protection from intervening teardown. Request construction establishes the logical byte relation; the real owner and dispatcher establish those machine conditions.

## Component and call depth

The independent closed component is [task_aggregate_selected_request_v1.hepta](../src/task_aggregate_selected_request_v1.hepta). It contains 22 functions: the frozen gate's complete 20-function closure, the existing byte-word writer, and the constructor. All 21 retained function bodies are unchanged. The constructor inlines the original ordered five phase checks and four OR operations to remove one wrapper frame.

Use this alternative component when both the constructor and gate are required. Its gate export duplicates the frozen gate component's export, so both complete objects must not be linked together. The old aggregate, gate and original SOURCE driver files remain available at their existing paths.

| Bound | Constructor | Retained gate |
| --- | ---: | ---: |
| Instructions | 26,147 | 27,106 |
| Blocks | 1,280 | 1,267 |
| Byte loads | 3,224 | 3,536 |
| Byte stores | 304 | 0 |
| Active frames | 3 | 4 |

These are conservative static bounds. The complete source is 111,094 bytes, with 2,767 lines, 152 blocks and 2,569 static instructions. It preserves the existing 131,072-byte component cap, 65,536 instruction fuel, 8,192 block fuel and four-frame limit. One surrounding HIA caller frame is available for the constructor, subject to that caller's own total cost. The retained gate already uses four frames and has no additional wrapper-frame qualification.

## Current validation

Root reproduced the complete 14,760-check static and reference-data result from the frozen 12-input index. Root also reproduced the independent 7,269-check result from 13 complete inputs; that review found no concrete blocker within its static and finite-data scope. The source inverse reconstructs the complete frozen parent; the result also checks the preserved gate body, all generated fields, full output identity and exact write schedule. The complete check-log identity is computed by the reviewer; it is not presented as a separately created Git object.

The fixture has 102 constructor attempts: 58 requests ready, 39 ordinary refusals, and five SOURCE argument-admission refusals. The planned roundtrip calls the retained gate as a separate entry for each of the 58 successful outputs. Thus the expected SOURCE census is 155 admitted VM calls and returns, with five additional rejected argument attempts. The new SOURCE driver and its independently reviewed actual execution are the next validation step; this document does not record an execution of the constructor.
