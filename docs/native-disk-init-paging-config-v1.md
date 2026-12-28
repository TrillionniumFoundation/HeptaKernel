# Native HIA cold paging-header configuration v1

This component transfers the production bootstrap's 64-byte paging-header initialization into an ordinary native HIA function. The generated candidate replaces the original eight initialized assembly words with zero storage and calls HIA after successful memory startup, before the paging provider first reads the header.

The frozen 101/102 builds, their selected bootstrap, Make entry, drivers, and readers remain separate evidence. This component and its independently derived bootstrap do not claim a completed production runtime campaign.

## Entry and state contract

```text
native_disk_init_paging_config(
    header:  mutbuf[64],
    phase:   readbuf[8],
    request: readbuf[40]
) -> u64
```

The ordinary disjoint ABI carries six machine argument words. The readonly request contains five little-endian u64 words:

| Word | Meaning |
| --- | --- |
| 0 | Linked address of `paging_request`. |
| 1 | Linked address of the six-page table root `pml4`. |
| 2 | Linked address of the two-page copy area `user_first`. |
| 3 | Linked, page-aligned `__kernel_end`. |
| 4 | Request version 1. |

Validation is ordered: all three exact view lengths, phase 2, request version and numeric geometry, then every byte of the initially empty header. Every refusal preserves the entire mutable header and both readonly views.

The header, table root, copy area, and kernel end must be 4 KiB aligned. The kernel image begins at `0x100000` and ends no later than `0x5df000`. The complete 64-byte header, 24,576-byte table range, and 8,192-byte copy range must lie inside that image and be pairwise disjoint. Addition must not wrap. The Python oracle independently computes mathematical intervals and sorts them to check separation.

Success writes exactly these eight words:

```text
[3, 0x100000, __kernel_end, pml4, 0, 0, 0, user_first]
```

The function returns zero. Incorrect lengths, version, or geometry return full-width `-EINVAL` (`0xffffffffffffffea`). A different phase or any nonzero initial header byte returns full-width `-EBUSY` (`0xfffffffffffffff0`). Calling again after success therefore refuses without changing the published header.

The caller supplies accessible, mutually disjoint views. Numeric addresses in the request are checked as values; this ordinary buffer API does not expose the buffer's actual address. Final linked-image qualification must bind the request's relocated values to the actual argument pointers and prove the phase/request/header ranges disjoint. Host native tests identify their numeric image addresses as synthetic and do not claim that final ELF binding.

## Why this cold insertion point is valid

The derivation pins the complete original `disk_init_anon_config_boot_v1.S` and the four HIA sources involved in memory admission, memory startup, paging startup, and the paging provider.

| Earlier operation | Relevant access | Relation to the paging header |
| --- | --- | --- |
| 32-bit bootstrap | Loader words, initial page tables, and architecture transition registers. | It does not read the 64-byte paging header. |
| Descriptor start and activation | Dedicated descriptor request, GDT, IDT/TSS, and activation storage. | They receive separate roots. |
| `native_disk_init_memory_admit` | Copies startup bytes `[0,32)` into boot work `[167856,184240)` and updates early observation slots. | The header is startup bytes `[57264,57328)`. |
| `native_disk_init_memory_start` | Borrows metadata `[0,4096)`, PMM work `[36864,49152)`, and claim work `[49216,61504)` relative to its memory root. | Its borrowed ranges exactly skip header bytes `[49152,49216)`. |
| New configuration entry | Receives only the 64-byte header plus readonly phase and geometry. | It runs after memory startup's zero-status guard while phase remains 2. |
| `native_disk_init_paging_start` | Borrows startup bytes `[57264,57584)` as a 320-byte readonly request. | This is the first header consumer; the following 256 bytes are the already produced user-memory claim. |

The new owner never receives the adjacent claim as mutable authority. Native tests also check complete accessible guard/canary regions, so writes beyond the admitted 64-byte state are detected.

## Reversible production-source derivation

[author_disk_init_paging_config_boot_v1.py](../tools/author_disk_init_paging_config_boot_v1.py) makes exactly three edits to the frozen production configuration bootstrap:

1. Replace `paging_request: .quad 3,__kernel_start,__kernel_end,pml4,0,0,0,user_first` with `paging_request: .fill 64,1,0`.
2. Add the new ordinary HIA call and full-width failure guard immediately after `memory_start_guard_return`.
3. Add a separate readonly, relocated 40-byte geometry request.

The inverse transformation must equal the entire original file. The resulting [candidate bootstrap](../arch/x86_64/disk_init_paging_config_boot_v1.S) contains 27 assembly call sites; the original contains 26. Header extent, adjacent user-memory storage, provider arguments, and existing observations retain their original source layout.

This is an independently derived candidate, not an edit to the selected 102 bootstrap. Linking it with the new native object still requires exact final-ELF geometry, call-order, provider, and synchronous boot-stack verification, followed by its own execution evidence. The previous 102 campaign cannot establish those new results.

## Native validation and saved replay

[test_disk_init_paging_config_v1.py](../tests/test_disk_init_paging_config_v1.py) compiles the actual HIA source twice with the unchanged admitted disjoint compiler and empty PATH, checks identical objects, validates the ordinary six-word ABI, and admits/links the object with the pinned Core tool. The test verifies loaded library text against the ELF bytes before and after calls.

The independent oracle does not use the author's output words or its geometry implementation. Tests use separate guarded mappings for all three views, protect phase/request mappings as readonly, exercise both exact guard sides, and retain every byte before and after each call. Positive layouts cover the three physical orderings and image/adjacency boundaries. Negative cases cover all 64 nonzero-header byte positions, each bit of phase/version, malformed shapes, alignment, overflow, overlap, and validation precedence. Successful roots are called again to check refusal without mutation.

Nine deliberately incorrect HIA variants are compiled and invoked as actual machine code: ignored phase, truncated phase, ignored version, skipped first/last header byte, allowed overlap, allowed wrap, incorrect table-root value, and incorrect header offset. Each must produce an observable difference from the independent oracle. These are ordinary host memory tests, without privileged operations or replacement subject stubs.

```sh
python3 -I -S -B tests/test_disk_init_paging_config_v1.py \
  --core-compiler /fresh/toolchains/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-directory /fresh/toolchains/profiles/disjoint \
  --output /fresh/paging-config-native-v1

python3 -I -S -B tests/test_disk_init_paging_config_v1.py \
  --replay /fresh/paging-config-native-v1/report.json \
  --output /fresh/paging-config-native-v1-replay.json
```

Output directories must be fresh and outside the checkout. The source catalog follows this module's actual local dependency graph rather than scanning all globally imported modules. Full source snapshots, compiler/qualification identities, deterministic compile receipts, ABI/prelink records, linked libraries, and complete raw call records are retained. Saved replay performs no new compiler, native subject, or guest invocation.

## Other assembly-initialized state

This change owns exactly the paging header. The following states were identified in the same production-source audit:

| State | Current production declaration | First relevant boundary |
| --- | --- | --- |
| Namespace | `namespace` equals `frame_bridge_context` and `bridge_context` at `system_context+65600`; two 48-byte entries encode IDs/names `1/alpha` and `2/beta`. | The first whole-root exposure is `native_disk_init_usercopy_frame` after syscall capture; the early anonymous/memory roots end before it. Internal namespace reads require a separate audit. |
| Runtime observation header | `"HDKINIT1"` and version 1 at `runtime_state`, followed by zero counters. | Memory admission updates its early phase/count/status slots. |
| Loader request prefix | Two zero capture words followed by linked kernel bounds in `boot_request`. | The 32-bit loader capture writes the first words; HIA memory admission copies the 32-byte request. |
| Descriptor/context/import requests | Readonly symbol geometry, handler pointers, and the two fixed import paths. | Their existing HIA owners validate and consume dedicated views. |
| Bootstrap GDT and identity-map entries | Architecture transition data written before 64-bit HIA entry. | Required to enter the current 64-bit execution environment. |

Namespace ownership, other static policy, production integration, and full Linux acceptance are not inferred from this 64-byte component's native tests. Its scope is cold first initialization only.

