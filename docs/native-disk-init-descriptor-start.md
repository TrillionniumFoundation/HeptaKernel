# Native descriptor-start coordination

`src/disk_init_descriptor_start.hepta` moves the descriptor invocation counter and status publication into an ordinary HIA coordinator. It calls the complete unchanged descriptor-table provider once after validating all three outer view sizes. IDT/TSS activation and the fatal-status decision remain separate operations.

The added component and host campaign require native CI execution before they can be marked qualified. This document describes the source contract and the exact acceptance campaign. It does not record a completed host run, a guest run, LIDT/LTR execution, physical ownership, or whole-Linux completion.

## Roots and sequencing

| Root | Bytes | Use |
| --- | ---: | --- |
| Readonly request | 2,128 | Original descriptor request and all 256 trap targets |
| Mutable startup | 184,320 | Existing `[gdt, boot_stack)` aggregate; GDT at 0/72, IDT+TSS at 151,552/4,200 |
| Mutable observation | 16 | Wrapping invocation count at 0; zero-extended provider status at 8 |

All size checks happen before any root access or write. A shape refusal returns unsigned `-22` and leaves every root and the observer untouched. With valid sizes, the coordinator increments the old count with 64-bit wrap, borrows the two disjoint provider destinations, calls `native_disk_init_descriptor_tables(readbuf, mutbuf, mutbuf) -> u32`, ends both loans, stores the zero-extended 32-bit result, and returns the same 64-bit value. The previous status remains available to the provider until it returns.

The coordinator does not pre-clear provider storage or roll back provider effects. Startup intervals `[72,151552)` and `[155752,184320)` remain unchanged, totaling 180,048 bytes. The original 2,128-byte request also remains unchanged. The intended physical aggregate ends at the active boot stack; final linked-symbol, permissions, stack-exclusion, and whole-runtime checks are still required before runtime integration credit.

The unchanged provider source SHA256 is `1dd267b16fce3f7b604ee240e32b2baca8e94f9a18c865ff7367f7a7e4c3bf9c`. Its existing architectural contract continues to require malformed request refusal before trap-target inspection, bad-target refusal before initial-state inspection, complete pre-publication validation, and no partial IDT/TSS/GDT publication on refusal.

## Independent host acceptance

The component builder reproduces the caller and the unchanged provider twice under their released disjoint and borrowed-view compilers. The original two-object graph passes the native ordinary gate with exactly three ABI records and one external call. The host test loads that graph and composes the independent architectural packing/decoding oracle in `tests/disk_init_descriptor_support.py` with caller sequencing.

| Campaign | Coordinator entries | Provider evidence |
| --- | ---: | --- |
| Original graph, valid outer shapes | 77 | 16 architectural successes; 61 request, target, dirty-state, and replay refusals |
| Original graph, malformed outer shapes | 15 | No provider admission or writes |
| C observation graph, valid outer shapes | 96 | 12 complete u32 statuses × 4 initial counts × 2 old statuses, with observed import arguments/order |
| C observation graph, malformed outer shapes | 15 | No C import call or root writes |
| Separately compiled caller controls | 21 | Bounded normal returns that the oracle must reject; excluded from production-caller counts |

The production caller therefore has 203 required entries: 92 in the original graph and 111 in the controlled graph. Original-provider admission (77) is reported separately from directly observed C import calls (96). The 21 compiled controls bring total coordinator invocations to 224 without inflating either production coverage or original-provider coverage.

Original-provider cases cover all eight allowed bootstrap accessed-bit forms, relocated and high encoded layouts, last-fitting GDT/IDT/fault-stack/IRQ-stack extents, and a declared image ending exactly at the IRQ stack. Selected malformed requests, first/IRQ/last trap targets, IDT and TSS bytes, GDT entries, and three publication-replay forms preserve the existing validation order. The provider's separate exhaustive descriptor suite remains unchanged.

The C observer is a host-only test double. It verifies the exact request and destination pointers and sizes; captures the incremented count, still-old status, and original boundary words at import time; writes distinguishable bounded GDT/IDT/TSS effects for both zero and nonzero return values; then returns the selected u32 status. It executes no descriptor activation and receives no original-provider credit.

Every entry compares all 186,464 root bytes and all 192 canary bytes. Production comparisons total 37,852,192 root bytes and 38,976 canary bytes. The request, both large preserved startup intervals, and the complete observation record are retained in each before/after trace, including refusals. The trace also retains every compiled-control root and canary.

## Controls and evidence custody

The 21 controls alter only caller source and retain the export/import ABI. They cover wrong accepted outer sizes, wrong count arithmetic/publication, incorrect bounded GDT or table views, discarded/truncated/sign-filled u32 results, omitted or misplaced status publication, discarded return values, premature status clearing, pre-provider GDT/IDT clearing, and a write into unrelated preserved startup storage. C argument checks return normally before any read through incorrect provider pointers or lengths. Passing controls require both normal return and a detected difference with intact guards; compile failure, a signal, or a missing return does not count.

`calls.jsonl.gz` retains full guarded roots and observations. An offline replay reconstructs the exact seeded fixture inventory, verifies every saved input, rejects missing or duplicate cases, recomputes expected effects through the architectural oracle, and checks all production and control results. This replay adds no native execution credit. `attempts.jsonl` records each attempted call before entry and its return, so incomplete execution remains visible.

Source custody is a static AST-derived local import closure plus the builder's exact source inputs and the C observer. Source originals and retained copies, released compiler qualifications, compiler binaries, twice-compiled object bytes, gate artifacts, relocation-only linked text, loaded text, host-tool identities, compiler stdout/stderr, and saved roots are reread before a PASS report is allowed. The unchanged stack capacity and reserve policy apply to the complete caller/provider graph.

## Reproduction

After reproducing the released core, kernel, view, and disjoint compiler directories:

```sh
python3 -I -S -B tests/disk_init_descriptor_start_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --views-compiler-dir build/link-views-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/descriptor-start-component
python3 -I -S -B tests/test_disk_init_descriptor_start.py \
  --native-report build/descriptor-start-component/report.json \
  --output build/descriptor-start-host
```

A host PASS establishes bounded coordinator sequencing and architectural byte construction in host buffers. It leaves live descriptor activation, encoded-address provenance, the actual boot path, concurrent descriptor publication, and full Linux acceptance unqualified.
