# Ordinary clocksource elapsed composition

This source candidate connects three frozen ordinary objects. It adds an independent builder, host recorder and saved reader, and leaves shared native/static helpers, Make and workflows unchanged. The wrapper source checkpoint is db5347e1169ada849ca892dd94a77b06690ce454.

No new compilation, native call or saved qualification has run at this preparation stage.

## Exact graph

| Link role | Export suffix | Parameter codes | Flat words | Result/effects | Records |
| --- | --- | --- | --- | --- | --- |
| delta | clocksource_delta_v1 | 1,1,1,1 | 4 | 1/0 | 1 |
| cyc2ns | clocksource_cyc2ns_v1 | 1,1,1,7 | 5 | 1/12 | 1 |
| elapsed | clocksource_elapsed_v1 | 6,7 | 4 | 1/14 | 3 |

All names have the prefix native_linux_. The elapsed object imports the other two names, once each, with their complete original signatures and contract 1. The expected graph is 3 objects, 5 ABI records, 2 call relocations and 1,696 metadata bytes. Source HIA and original provider ABIs are unchanged.

The public read view is exactly 48 bytes: six complete little-endian raw words for now, last, mask, maximum delta, multiplier and shift. The mutable output is exactly eight bytes. Both shapes precede the first read/provider call. Clipped cycles still pass through shift admission.

## Build and complete binding

The candidate preserves 18 complete original helper functions. The static linker differs only by the already adopted --hash-style=gnu argument. Core/Disjoint Q9 qualification and the original capacity-24 gate are unchanged.

The fresh plan is two identical empty-PATH compiles per object: six Disjoint processes, one original Core gate compile, one native gate invocation and one decoder. Subject load/call counts during build are zero. These are expected counts until actual execution.

Admission, metadata inspection and ld consume the same sealed three-object memfds. Gate topology must place both providers before the caller; either provider order is valid. The exact original metadata sections are concatenated. All object text bytes are compared after recomputing only the two declared E8/PLT32 displacements to unique provider addresses.

The original ordinary ELF validator checks every loader-visible symbol/hash/dynamic record and section permission. An additional complete-layout check covers all final text bytes: original object spans, explicit alignment fills, and no unexplained prefix/suffix. Fill bytes must be sequences from a bounded x86 NOP list, with each 16-byte-alignment gap shorter than 16 bytes.

## Stack and saved decoder

The original complete-graph analyzer starts from all three exports and follows cross-object direct calls. The unchanged policy is:

    required = 3 * (complete_body_bound + 8) + 4096 <= 65536

Every export is attempted before aggregate rejection. A provider's previous standalone result cannot substitute for the new composition.

The decoder recorder preserves exact argv, actual text input, explicit empty stdin, byte stdout/stderr and status. The saved stack function is a two-edit derivative: it receives the saved record and parses its complete byte coverage. It remeasures all three graphs without starting another decoder. Results must be exactly JSON-equivalent, including full integer values.

## Public host and saved records

The fixed corpus retains 19,900 delta-parent cases, 4,964 cyc2ns-parent cases and 195 shape pairs: 25,059 unique rows. Alignments 0 and 1 plan 50,118 public elapsed calls. Expected results come from the independent wide-integer/byte model.

Two separate physical allocations retain complete input/output roots and guards. Every logical address and all four flattened arguments are recorded. Read-input bytes, output bytes and both allocations' guards are compared completely. This observes the typed read contract and full byte preservation; it makes no OS page-protection claim.

The single subject library is sealed before load. All three addresses and complete loaded text are checked before and after calls. Only elapsed is directly invoked. Direct provider calls are zero; independently instrumented provider-call counts remain unspecified.

The journal records started/returned/raised events and full raw status. Phase logs persist on failure, including refused attempts; catching a refusal does not allow success. Saved replay checks ordered records, full roots, journal, source/tool/build identity and loader receipts with zero new compiler, decoder, gate, subject load or call.

## Pure controls and closure

The proposed 23 source/data controls check exact contracts, whole-function provenance, corpus/alignments, synthetic root/guard/address/status mutations, topology, NOP gaps, saved decoder bytes and failures, unchanged stack policy, full-u64 JSON/journal binding, phase-failure persistence and actual CLI delegation. Synthetic data is explicitly labeled. No control invokes machine subjects, tools or gates.

Two .py.txt fixtures preserve complete earlier native/static source as data. They are never imported, and avoid pinning a changing shared module. The original ordinary values builder is also pinned provenance data. The new AST plus explicit pins determines the actual closure; earlier source counts are not reused.

Build CLI: tests/linux_clocksource_elapsed_v1_build_support.py build/verify.
Host CLI: tests/linux_clocksource_elapsed_v1_native.py run/verify.

All requests use isolated Python flags. Outputs/TMPDIR must be fresh, canonical and outside source/tool roots. Exact requests, source identities and original bytes are supplied in the preparation packet. Source controls and every machine phase await their own review.
