# Native disk-init paging activation coordination

This component moves the count/status updates and CR3-to-PIC sequencing into HIA while preserving the original privileged terminal bodies.

The component and host campaign are **prepared for execution**. The counts below describe the required inventory; they are not recorded passing observations. A frozen boot-call compiler lock and a compiler report with released:true are prerequisites. Full Linux acceptance remains **HOLD**.

## Contract

The export is native_disk_init_paging_activate(mutbuf observation, u64 expected, u64 candidate, u64 phys_bits) -> u64. The observation root is exactly 32 bytes. Its address and length plus the three scalar values occupy five ABI register words.

| Observation offset | Field | Publication |
| ---: | --- | --- |
| 0 | CR3 reload calls | Wrapping u64 increment immediately before the reload import |
| 8 | CR3 reload status | Complete u64 result immediately after the reload import |
| 16 | PIC mask calls | Wrapping u64 increment only after reload success |
| 24 | PIC mask status | Complete u64 result immediately after the PIC import |

Malformed lengths return the u64 encoding of -22 before any root access or terminal import.

For an accepted shape, the caller increments offset 0, passes expected, candidate and phys_bits unchanged and in order to native_disk_init_cr3_reload, and publishes its complete result at offset 8. Every nonzero u64 result returns immediately, preserving offsets 16 and 24.

Only a zero reload result permits the counter at offset 16 to increment and native_disk_init_pic_mask_all() to run. That import has no parameters. Its complete result is published at offset 24 and returned. The caller does not publish a phase or reset any counter or old status before a call.

The caller uses hepta.hia.program.bootcall.v1, .hia.babi, magic HIABCW01 and contract 6. Its metadata contains one export and two imports with one external call site each. The exact original terminal declarations remain:

| Import | Parameters | Result | Effects |
| --- | --- | --- | --- |
| native_disk_init_cr3_reload | u64, u64, u64 | u64 | privilege, trap |
| native_disk_init_pic_mask_all | none | u64 | privilege |

## Original-terminal custody

The builder requires released boot-call and kernel compiler reports. It compiles the caller twice with the former and the original CR3/PIC sources twice with the latter. Public ELF symbol renaming preserves every original terminal text byte. A sealed three-object static link binds the original terminal text, caller metadata and declared relocations.

That image is inspected as bytes and never loaded on the host. The component adds one caller object while retaining two existing terminal objects. It adds **zero ordinary native prelink graphs** and makes no claim that a general mixed-profile linker gate admitted this graph.

## Controlled host imports and independent model

The host image contains only the original caller object and a C fixture. The fixture exports the exact CR3 and zero-argument PIC signatures, performs no control-register access or port I/O, and returns independently configured u64 statuses.

Each import records its identity, the three CR3 scalar arguments, and all four observation words. PIC records an import with three zero argument fields; its absence of arguments is also fixed by the source declaration and exact metadata inspection. Volatile root reads preserve the observation point. The C fixture never modifies the observation root.

A Python model independently operates on four packed words. It predicts the complete return, all 32 final root bytes and all import-time state. Every guarded call also compares all 64 external guard bytes and the complete fixed-size C observation record, including unused zero slots. Consequently, a late increment or early status reset is detected even when final memory happens to match.

Scalar values in this campaign are transport probes. Some deliberately exceed physical-address or physical-width limits. They are supplied only to the C fixture and do not qualify actual CR3 values or hardware preconditions.

## Seeded case inventory

A retained 32-byte seed produces an additional full-width scalar vector and the independent observations used for malformed shapes and compiled controls. The exact complete case inventory is reconstructed during saved-trace verification.

Four counter pairs are crossed with two old-status pairs and six scalar vectors:

| Dimension | Values |
| --- | --- |
| Reload/PIC counters | (0, 7), (1, 2^64 - 1), (2^32 + 3, 2^63), (2^64 - 1, 2^64 - 2) |
| Old reload/PIC statuses | (0, 2^64 - 1), (2^63 + 31, 2^32 + 0x1234) |
| Scalar vectors | Five fixed triples and one seeded full-width triple |

The fixed triples are (0, 0, 0), (1, 2, 32), (0xfffff000, 2^32, 52), (0xfedcba9876543210, 0x123456789abcdef0, 0x8000000100000007), and (2^64 - 1, 2^63, 2^64 - 22).

Each of the 48 configurations receives all twelve PIC status values after reload success, then all eleven nonzero reload statuses that must short-circuit PIC. The status set is:

0, 1, 22, 2^32 - 1, 2^32, 2^32 + 1, 2^63, 2^63 + 7, 2^64 - 22, 2^64 - 8, 2^64 - 2, 2^64 - 1.

The nonzero values 2^32 and 2^63 have zero low u32 bits. They explicitly require a complete u64 refusal guard.

| Production group | Coordinator calls | Controlled terminal calls |
| --- | ---: | ---: |
| Reload success followed by all twelve PIC statuses | 576 | 1,152 |
| Eleven nonzero reload statuses, PIC untouched | 528 | 528 |
| Guarded malformed shapes | 6 | 0 |
| Inaccessible-pointer malformed shapes | 6 | 0 |
| **Original caller total** | **1,116** | **1,680** |

Forty-eight valid cases have both statuses zero, 528 have a PIC refusal, and 528 have a reload refusal. These configured statuses exercise caller behavior; they are not observed hardware results.

Malformed lengths are 0, 1, 31, 33, 2^32 + 32 and 2^64 - 1. Guarded refusals must leave every byte unchanged and make no import. A forked child repeats all six lengths with the payload page protected by mprotect(PROT_NONE), requiring a normal -22 return and zero imports. A signal or timeout fails the test.

The 1,110 guarded production calls compare **35,520 full root bytes and 71,040 guard bytes**. Protected-page calls have no root-byte comparison credit.

## Thirty-eight compiled controls

Every changed caller must compile twice, retain the exact import/export contract and two static call sites, link without an unresolved symbol, preserve guards, return normally and disagree with the independent return/root/event model.

Controls cover incorrect shape acceptance, truncated length checks, writes before shape validation, missing/reset/misincremented/moved/truncated counters, late counter updates, early old-status clearing, missing/moved/truncated status publication, low32-only refusal, refusal fallthrough, rejection of reload success, premature PIC reset, and incorrect return values.

Six additional scalar controls independently truncate expected, candidate and phys_bits to u32, then swap each of the three scalar pairs. Their C snapshots must disagree with the original argument order and width. All three control arguments have distinct nonzero high halves.

All control accesses remain physically inside the allocated 32-byte root. The accepted-31-byte variant uses a nonzero configured reload status and returns after touching only offsets 0 through 15. Larger accepted lengths still touch only actual bytes 0 through 31. Compiler rejection, traps, observer overflow and guard damage do not count as successful controls.

The planned total is **1,116 original-caller calls plus 38 normal-return compiled controls, or 1,154 coordinator calls**. Terminal calls made by the altered callers are recorded from actual snapshots and remain outside production counts.

## Replay and custody

The suite retains seed.bin, case-inventory.json, full guarded before/after roots and every C snapshot in calls.jsonl.gz. Saved-trace verification reconstructs every seeded case, rejects missing or duplicate names, checks exact inputs and replays all root, guard, status and event comparisons. Offline replay adds no native calls. Protected-child attempts and output are retained separately.

Static local imports define the source closure. Original sources and their saved copies, ABI contracts, released compiler reports, original-terminal static artifacts, both C object compilations, all native control compilations, source changes, sealed link inputs, exact metadata and relocations, shared image bytes, full loaded text, tool identities and command outputs are reread before a host PASS can be recorded.

Actual privileged terminal executions and guest executions remain zero. Physical ownership, valid CR3 transition preconditions, actual PIC I/O, both final image encodings, complete runtime stack bounds and real guest observations require separate runtime qualification.

## Running after compiler release

Use fresh output directories after both released compiler gates pass:

```sh
python3 tests/disk_init_paging_activate_build_support.py \
  --bootcall-compiler-dir build/bootcall-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/paging-activate-component
python3 tests/test_disk_init_paging_activate.py \
  --native-report build/paging-activate-component/report.json \
  --output build/paging-activate-host
```

Retain both complete component and host directories and the referenced compiler artifacts. Python modes that disable assertions are rejected.
