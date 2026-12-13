# Native disk-init memory admission runtime integration

## Scope

This change routes the fixed disk-init memory-admission stage through
`native_disk_init_memory_admit`. The previously qualified standalone
coordinator owns phase 1, the wrapping memory-call counter, the 32-byte boot
request copy, the call to the unchanged memory-admission provider, and
publication of its complete 64-bit return value.

The original 32-bit transition, trap entry, physical storage, and provider
bodies remain outside this migration. The assembly still records the machine
RSP, passes the three root views, calls the coordinator once, and takes the
existing fatal path on any nonzero 64-bit result. PMM and the first six user
frame allocations remain in the separate memory-start coordinator.

The default runtime now contains 81 native objects. The complete build,
executable bindings, stack controls, and 22 actual PC/Q35 boots passed on one
frozen image. The prior standalone 191-call host campaign is referenced
separately; it is not counted again. Whole-Linux acceptance remains **HOLD**.

## Existing storage and root ownership

The startup parent view uses existing bytes from `boot_request` at
`0x400050` up to, but excluding, `boot_stack` at `0x42d000`. Its exact
extent is 184,240 bytes. It is contained in the original writable load
segment; the active boot stack is outside it.

| Root | Address or interval | Bytes | Access |
| --- | --- | ---: | --- |
| Low boot metadata | Physical address 0 | 1,048,576 | Read |
| Extra boot metadata | Actual `__kernel_end` to `0x5df000` | Dynamic | Read |
| Startup storage | `boot_request` to `boot_stack` | 184,240 | Mutable |

The three root intervals are pairwise disjoint. The startup parent
intentionally contains the existing request, runtime records, intermediate
storage, and boot work. It is not inserted as an additional independent root
in the existing resident-root inventory.

| Startup field | Offset | Bytes | Coordinator action |
| --- | ---: | ---: | --- |
| Boot request | 0 | 32 | Read and copy |
| Phase | 48 | 8 | Store 1 |
| Memory-call count | 160 | 8 | Increment modulo 2^64 |
| Memory status | 168 | 8 | Publish complete provider result |
| Captured RSP | 264 | 8 | Preserve |
| Original boot work | 167,856 | 16,384 | Loan to original provider |

The complete intervals `[0,48)`, `[56,160)`, and
`[176,167856)` remain unchanged by the coordinator. The request copy
precedes the provider call even when the original work receipt is occupied
and the provider returns EBUSY. The coordinator does not prevalidate the
extra root or reorder the provider's refusal checks.

RSP capture now occurs immediately before HIA publishes phase 1. The
environment is the existing single BSP with IF clear. The preserved claim
is provider-visible ordering and final records, rather than identical
instruction timing between those two observations.

## Native and executable binding

The runtime builder retains the exact 80-object predecessor through
`preserved_memory_start_runtime_report`. The reader checks the SHA-256 and
length of the exact JSON byte buffer it parses, its fixed child path,
schema, output directory, and 80-object inventory. It calls the predecessor
verifier and binds every preserved semantic field, source snapshot, and
object prefix. There is no newly embedded complete predecessor dictionary.

The added coordinator joins the unchanged four-object memory-provider
closure: five objects, nine ABI records, four relative calls, and the
unchanged gate capacity of 24. The caller itself has one import and one
relative call to `native_disk_boot_memory`. Both final ELF images bind its
complete relocated native text and preserve the prior 80 native bodies.

The assembly proof binds the 7-byte RSP capture, all 35 argument bytes,
the 5-byte coordinator call, and the 9-byte 64-bit refusal guard. The
separate memory-start proof retains phase 2, its argument sequence, its
64-bit refusal guard, and the following paging counter. The current
runtime keeps 23 assembly call sites.

## Reproduction and required evidence

The existing compiler configuration and `disk-init-runtime` target build
the new default image. The additional gates are:

```sh
make test-native-disk-init-memory-admit
make test-disk-init-memory-admit-binding
```

The component target recompiles the unchanged standalone source against
the retained memory-provider receipt and runs its host oracle suite. The
runtime-binding gate checks the preserved predecessor and native closure,
physical roots, both executable images, and 32 negative controls for
receipt, RSP, argument, call-target, full-width-guard, and native-body
alterations. It does not execute HIA or boot a guest.

The 13 existing current-runtime entry checks require 81 native objects.
The memory-start receipt regression continues to target the preserved
80-object layer through its semantic receipt. Its historical assertion is
not changed into a current-runtime object-count assertion.

The frozen build binds 369 functional inputs and their exact snapshots.
All 80 predecessor objects, totaling 2,296,960 bytes, are byte-identical.
The added caller contributes 3,650 bytes of native text and is identical to
the previously qualified standalone object. The complete linked-image stack
proof keeps the
20,032-byte synchronous maximum, 64,192-byte required capacity, and
65,536-byte configured stack. All 32 new binding controls, seven preserved
memory-start receipt controls, and 48 existing stack controls passed.

The same image passed 22 new boots and 924 completed syscall returns.
The PMM matrix covers both PC and Q35 at 16, 32, 64, and 96 MiB plus two
8 MiB admission refusals: 10 boots and 616 returns. The default matrix
adds 12 boots and 308 returns, retaining ordinary startup, missing-file,
malformed-ELF, layout, low-memory, and module-overlap cases.

The compact [runtime checkpoint](../validation/native-disk-init-memory-admit-20261213/runtime.json)
binds the source base, image, reports, per-case counts, and complete private
archive hashes. A first harness run selected ELF32 for canonical physical
metadata; it was corrected to use linked ELF64 while retaining both-image
execution checks. An incomplete rebuild ran out of temporary disk space.
A later guest invocation lacked the portable fixture-tool environment and
ended before launching any guest. All failed attempts are preserved as
excluded diagnostics with zero guest credit.

Complete successful and failed originals are retained in verified private
capsules. This change adds no artifact-upload paths. General memory
management, scheduling, SMP, reclamation, and full Linux equivalence
remain outside the qualified scope.
