# Ordinary fault-record publication: bounded host contract

This component publishes supplied capture bytes into a fault record. Its host
campaign executes only ordinary native HIA code with three separate, fully
allocated buffers. No processor exception, control-register access, privileged
terminal, guest, or runtime fault path executes during this campaign.

The component is useful preparation for migrating the existing assembly
publication work. Integration still needs its own exact architectural-entry,
physical-root, whole-object and 16 KiB fault-stack proofs. Standalone component
compilation or host success does not supply those proofs.

## Inputs and terminal-state behavior

The six-word native interface is:

~~~text
native_disk_init_fault_publish(
    capture_pointer, capture_length,
    record_pointer, record_length,
    runtime_pointer, runtime_length
) -> u64
~~~

The declared HIA roots are a read-only capture of exactly 208 bytes, a mutable
record of exactly 256 bytes, and a mutable runtime state of exactly 512 bytes.
All roots must be owned and nonoverlapping.

| Bytes | Supplied meaning | Required publication |
| --- | --- | --- |
| capture 0–31 | Four full-width supplied control words: CR2, CR3, CR0, CR4 | record 176–207 |
| capture 32–207 | Original 176-byte saved frame | record 0–175 |
| record 208–255 | Existing trailing data | unchanged |
| runtime 16–23 | Phase word | little-endian 15 |
| All other runtime bytes | Existing runtime data | unchanged |
| Entire capture | Supplied input, including high bits | unchanged |

The model computes the diagnostic independently from the input frame:

~~~text
((u64(capture[152:160]) << 32) mod 2^64) OR u64(capture[160:168])
~~~

The first term uses the vector word; the second term retains every bit of the
error word. The vector's upper 32 bits disappear through normal 64-bit wrap,
while error bits above bit 31 remain significant.

The normal return is a diagnostic, not a zero-for-success convention. Both
zero and the bit pattern normally used for -22 are legitimate diagnostic
values for synthetic input. Every test therefore compares all output bytes as
well as the complete u64 return.

An inexact root length returns full-width -22 and leaves every root unchanged.
The reviewed source performs all three exact-shape checks before payload access.
The host checks refusal returns and unchanged complete allocations; it does
not use inaccessible memory to observe the time of an attempted read.

## Independent oracle and complete allocations

The Python oracle consists of two slice copies, a little-endian phase store,
and the formula above. Native results, object instructions, or ABI receipts do
not construct the expected bytes.

Every call receives newly allocated, pairwise-disjoint storage. The test checks
the allocation ranges before the call, then compares the whole capture,
record, and runtime allocation and both 64-byte guards around each root.
An admitted call compares 976 logical root bytes and 384 guard bytes.

Shape cases use only small declared lengths between zero and eight bytes above
the required size. The actual allocation covers the entire declared extent
and at least the normal root size. Extra owned bytes are also compared.
There are no huge pretend spans, inaccessible pages, invalid pointers, memory
protection changes, or deliberately faulting calls.

Seeded dirty roots make stale bytes visible. For control witnesses, unchanged
record bytes are chosen as complements of the corresponding expected output,
and source-word alternatives have distinct fixed values. These witnesses do
not depend on a random byte happening to expose a defect.

## Inventory and observed execution

The authored inventory below passed at source c776f23d88373be175cdbe663cd79b9ac6ba2dc9
in the completed 2026-12-14 host job recorded below. The categories preserve
original-source entries, control witnesses and compiled normal-return controls.

| Inventory | Calls |
| --- | ---: |
| 14 vector boundaries × 14 error boundaries | 196 |
| Each of 64 individual bits in both operand roles | 128 |
| Independently seeded full-width vector/error pairs | 64 |
| Complete zero, one, and walking-byte roots | 3 |
| Re-publication of four preceding results | 4 |
| Single-root and combined exact-shape refusals | 19 |
| **Original main campaign** | **414** |
| Original source run for each control witness | 32 |
| **All unmodified coordinator calls** | **446** |
| Compiled source-control calls | 32 |
| **Total native coordinator entries** | **478** |

Of the 446 unmodified calls, 421 have exact admitted shapes and 25 are shape
refusals. Six of those refusals are the original witnesses for source controls;
the other 19 belong to the main campaign. Cases are classified from their
input shapes, never from whether the diagnostic happens to equal -22.

The operand inventory includes zero, both sides of the 32-bit boundary, the
top 64-bit bit, all-one values, full-width error words, and a normal diagnostic
that equals the shape-refusal bit pattern. Complete frame and control copies
are checked even when the formula discards some vector bits.

Re-publication consumes the actual preceding normal output, after checking
that it matches the independent oracle. The terminal state and diagnostic must
be idempotent. This adds no in-flight publication observation.

## Bounded source controls

The 32 controls change HIA source and compile it twice with the released
ordinary disjoint compiler. They retain the same public ABI and complete
metadata. The test links each compiled object through a sealed input,
binds the complete loaded native text, and requires a normal return with an
observable mismatch against the original specification.

Controls cover:

- All three exact sizes, the two shape conjunctions, and the refusal value.
- Omitted frame, control-word, or phase publication.
- Incorrect source and destination offsets and missing first or last copied bytes.
- The phase offset and value, and writes into preserved record or runtime tails.
- The vector and error offsets, the vector factor, full-width error and return
  truncation, XOR in place of OR, and returning only the error word.
- Missing first or last bytes in the shared word reader and phase writer.

Changed-length controls use fully allocated oversized roots; copy offsets
remain in bounds. Reader and writer controls shorten loops or start them at
one. No control broadens a memory access beyond its declared root. Compiler
refusal, a trap, or process termination is a failed control campaign, not a
detected semantic defect counted as a normal return.

Every changed-source witness first runs against the original compiled object.
The separate original and control counts remain explicit. The control objects
are not substituted for the production component or included in its native
object count.

Reordering writes that lead to identical final bytes is deliberately outside
these tests. The source and complete native text preserve the reviewed
publication sequence; this host observer does not claim to measure intermediate
phase or byte-store order.

## Native identity, admission, and replay

The input must be a verified
heptakernel.disk-init-fault-publish-native.v1 report. The released compiler,
exact source and ABI bytes, both identical empty-PATH compiler outputs, complete
original object, complete linked text, and unchanged ordinary gate receipt are
checked before the first call. The production graph remains one object,
one ABI record, and zero external relocations under the original capacity 24.
It has no imported providers.

Each loaded library's complete native text is re-read after the campaign.
Original and control source bytes, object bytes, retained compiler outputs,
tool identities, source closure, sealed-link receipts and command logs are
also re-read. The original component verifier runs again.

The output retains the exact seed, immutable case inventory, all complete
guarded before/after roots, normal-return values, allocation ranges, compiler
outputs, source changes and loaded-text bindings. A separate replay reconstructs
every case from the seed and rechecks every recorded byte and expected mismatch.
Replay performs zero additional native calls.

The standalone measured stack bound is retained as a component receipt. It
does not include a real hardware fault entry and is explicitly not a proof
against the independent 16,384-byte IST stack. No existing stack capacity,
reserve, multiplier, checker, compiler lock, assembly, or provider changes here.

## Run

~~~sh
python3 -B tests/test_disk_init_fault_publish.py \
  --native-report build/disk-init-fault-publish-component/report.json \
  --output build/disk-init-fault-publish-host
~~~

A passing host report qualifies this supplied-byte ordinary function over the
bounded inventory. It still records zero actual faults, control-register
reads, privileged host executions, and guest executions. Physical provenance,
fault-entry correctness, exception nesting, intermediate publication order,
whole-runtime integration and the 16 KiB fault path remain separate work.
Full Linux acceptance remains **HOLD**.

## Observed result on 2026-12-14

[Run 49236025967](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236025967), [job 151470953052](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49236025967/job/151470953052), completed successfully at source [c776f23d88373be175cdbe663cd79b9ac6ba2dc9](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c776f23d88373be175cdbe663cd79b9ac6ba2dc9). It recorded **446 unmodified coordinator entries**, including **421 admitted-shape returns** and **25 shape refusals**, plus **32 compiled normal-return controls**, for **478 total native coordinator entries**. The original 414-call campaign and 32 original-source control witnesses remain separate in the replay receipt.

The original graph is **1 object / 1 ABI record / 0 relocations** under the unchanged capacity **24**. The host report has **402602 bytes**, SHA-256 **5cf2fe2a0549d502ad0700f0296395a4eeecc64e509bc57f24554d0fa10a7365**. The standalone required stack is **10,768 bytes** under the original 65,536-byte policy. It does not prove hardware entry or the separate 16 KiB fault path.

The [retained evidence](../validation/fault-publish-20261214/README.md) includes the exact raw job log, printed receipts and API metadata. Artifact **16730933418** contains **16,212,735 bytes**, SHA-256 **b3a586b184ffab0c91c0f907ed10a457c9a62346b57cc351615846a6c5f9c4c2**. Its exact nested reports remain in the artifact; the evidence collection did not download the ZIP or execute another test.

Actual fault entries, privileged host executions and guest executions remain **zero**. architecture_entry_qualified, fault_stack_qualified, runtime_qualified, actual_control_register_reads_observed and intermediate_publication_order_observed remain **false**. Full Linux acceptance remains **HOLD**.
