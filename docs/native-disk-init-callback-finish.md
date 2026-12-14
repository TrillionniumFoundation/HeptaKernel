# Native callback completion owner

The ordinary `native_disk_init_callback_finish` component owns the final observations on the normal callback-return path. Its inputs are a read-only 160-byte captured frame, a mutable 512-byte runtime observation root, and one opaque 64-bit frame-address value. The five machine words are two pointer/length pairs followed by that scalar.

The component has no imports and no privileged operations. Its original native graph remains one object, one ordinary ABI record and zero external relocations, admitted by the existing 24-object gate. This document and the host campaign do not qualify a hardware entry, guest execution, stack transition or architectural return.

## Terminal contract

All offsets below are bytes. Words are little-endian and eight bytes wide.

| Output | Admitted-call terminal value |
|---|---|
| Runtime 16 | 11 |
| Runtime 40 | Previous value plus one, modulo 2^64 |
| Runtime 112 | Captured-frame bytes 112 through 119, without narrowing or errno conversion |
| Runtime 200 | Complete opaque `frame_address` scalar |
| Function result | 0 |

The complete 160-byte frame is preserved. Runtime intervals `[0,16)`, `[24,40)`, `[48,112)`, `[120,200)` and `[208,512)` are preserved: 480 bytes altogether.

Either incorrect root length returns the full unsigned representation of -22 and preserves both allocated roots. The host supplies accessible backing storage for every declared extent, including oversize shape-refusal cases. It never supplies a pointer to inaccessible memory.

The source writes phase 13 before publishing the result, counter and scalar, then writes phase 11. The host compares terminal state after normal returns. It does **not** observe the intermediate phase-13 store, prove intermediate ordering, or establish atomicity. The exact source, compiled object and complete loaded text bind the reviewed implementation; that custody must not be described as a temporal host observation.

The scalar is neither dereferenced nor validated as a pointer by the component. Testing all its bit positions does not establish that it equals the captured-frame root address. Runtime integration must establish the physical root and scalar provenance separately.

## Independent host campaign

`tests/test_disk_init_callback_finish.py` uses a Python byte model that reads the original inputs and constructs the expected terminal roots. It copies the eight result bytes directly, performs the counter arithmetic independently and writes the three other terminal words. Native output is never used to calculate expected output.

The authored primary inventory is:

| Category | Calls |
|---|---:|
| 16 result values × 14 opaque scalars × 4 counter boundaries | 896 |
| Walking bits in result, scalar and incoming counter | 192 |
| Fresh seeded four-word combinations | 64 |
| Complete zero, one and walking-byte root patterns | 3 |
| Repeated calls using the actual preceding outputs and the same allocations | 16 |
| Fully allocated incorrect-length cases | 13 |
| Primary campaign | 1,184 |

The result inventory includes upper-bit values and full 64-bit representations of ordinary negative errno values. Those values remain data, not the component's return status. Counter boundaries include zero, one, UINT64_MAX-1 and UINT64_MAX. Prior runtime phases include 0, 11, 13 and UINT64_MAX; dirty values in every other field test preservation.

Every call compares both full owned allocations and four 64-byte guards. A normally sized call therefore compares 672 payload bytes and 256 guard bytes. Oversize cases compare their complete larger backing allocations as well.

Thirty-two source controls each receive an original-source witness before their compiled variant is called. The witnesses add 32 original calls; the variants add 32 normally returning calls. The intended complete inventory is therefore 1,216 original calls and 32 compiled controls, or 1,248 calls. Of the original calls, 1,199 have admitted shapes and 17 refuse shapes. These are authored inventory sizes; a PASS report derives actual counts from completed observations and independently replays the saved records.

## Bounded source controls

Controls cover both exact shapes, the shape conjunction and refusal result; omitted final publications; wrong field offsets and final phase; incorrect success/status returns; counter increment and source mistakes; narrowing of result, scalar, incoming count and incremented count; missing first or last bytes in the read/write helpers; and writes to two preserved runtime bytes.

Each edit is restricted to one named source function with a unique original anchor. All declared buffers are fully allocated and every control's reachable data access remains within its declaration. The controls change source and compile through the unchanged producer twice with an empty PATH. They do not patch machine code, add privileged operations, or arrange an intentional trap. Compilation refusal or a failure to return normally is a failed campaign, not a detected semantic control.

There is deliberately no control that merely removes or changes the intermediate phase-13 store: terminal observations could not establish that such a change was detected.

## Saved observations and custody

The host retains the random seed, complete case inventory, a before-call/returned journal, and compressed trace records containing every guarded root before and after each call. Independent readback regenerates the inventory, checks the oracle again, verifies all guards and original/control distinctions, and checks that repeated calls received the actual preceding roots at the same addresses. Readback adds no native calls.

The initial component report is verified before and after the campaign. The host re-reads source inputs and retained copies, compiler identities, native objects, metadata, linked and loaded text, linker outputs and all saved observations. Source controls retain both empty-PATH compile outputs and stderr, the exact changed source, sealed object inputs, a shared library with no undefined symbols, complete text binding and loaded-text observations. Native libraries remain alive until the final text readback.

## Architectural integration boundary

An eventual assembly caller must pass the already-bound captured frame and runtime roots and preserve the captured-frame slot. After the component returns zero, assembly must restore the captured-frame address to RAX before the existing saved-register restoration and RET. The component's zero result is a status; it is not the architectural callback return pointer.

The component's 65,536-byte standalone stack calculation does not prove the syscall stack. A runtime proof must include the existing 224-byte callback debt, the new eight-byte call return address and the complete measured callback-finish export bound. Existing terminal-exit and fatal paths remain separately covered. No host success changes the qualified runtime's object count, proves nested interrupts or faults, or establishes full Linux acceptance.

## Run

After building and verifying the component with the existing Core and disjoint producers:

```sh
python3 -B tests/disk_init_callback_finish_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/disk-init-callback-finish-component

python3 -B tests/test_disk_init_callback_finish.py \
  --native-report build/disk-init-callback-finish-component/report.json \
  --output build/disk-init-callback-finish-host
```

The source package makes no execution claim by itself. A completed host PASS must carry the actual counts and full evidence above. Privileged host calls, real syscall returns and guest executions remain zero; runtime and full Linux acceptance remain unqualified.

## Observed ordinary host result, 2026-12-14

[Run 49280465069, job 151621639357](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49280465069/job/151621639357)
completed successfully for source `6e5de5476182f28f3dc0e12403233e09acdf5975`
from `2026-12-14T12:32:43Z` to `2026-12-14T12:34:04Z`.
The unchanged released compiler reproduction, ordinary component build,
complete host campaign, final receipt, and artifact upload all passed.

The final receipt reports 1,216 original coordinator calls: 1,199 admitted
shape returns and 17 normal shape refusals. The original inventory comprises
1,184 campaign calls plus 32 original control witnesses. All 32 separately
compiled source controls returned normally, giving 1,248 native coordinator
calls in total. Sixteen calls repeat on the same live allocations.

Independent replay checked the complete attempt/return journal, seeded
inventory, 838,684 owned payload bytes, and 319,488 guard bytes, without adding
native calls. The admitted logical roots contain 672 bytes; the complete
160-byte input frame and the remaining 480 runtime bytes are preserved.

The admitted ordinary graph remains one object, one ABI record, and zero
relocations under the capacity-24 gate. The export bound is 2,232 bytes, or
2,240 including one real call return slot. The unchanged standalone policy
requires `3 * 2240 + 4096 = 10816 <= 65536`.

[Retained evidence](../validation/callback-finish-20261214/README.md) includes
the original full job log, exact CI receipt, API identities and artifact
identity. This host result observes terminal state only. It does not establish
intermediate publication order or prove that the opaque frame-address scalar
matches the root. Actual architectural syscall returns, privileged host
executions and guest executions are zero. Architectural return, syscall-stack,
and runtime qualification remain false; full Linux acceptance remains HOLD.
