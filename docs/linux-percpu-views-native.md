# Existing per-CPU snapshot objects: finite native composition

Status: the corrected private-identifier harness has completed one separately measured local native run. Its complete result is preserved in validation/linux-percpu-views-native-local-8180/attempt-03/. The fixed-environment GitHub CI remains pending. Both paths consume the four original HIA object files without rebuilding HIA source.

## Machine interface

The frozen byte report reconstructs every non-text byte of all four ELF64 objects with the original inert reader. It checks all eight 81-byte public wrappers against the original views overlay. Each logical [readbuf, mutbuf] pair is four machine words: input pointer in RDI, input byte length in RSI, output pointer in RDX and output byte length in RCX. The result is a u32 in EAX. The wrapper stores those four words in a 96-byte frame before a local direct CALL; no external runtime helper or alias checker is present.

The C declarations therefore pass four scalar parameters, never a by-value two-view struct. The original compiler lock permits synchronous borrowed storage but requires mutable views to be disjoint. The harness owns its allocations and checks their extents, addresses and successful mprotect state before calling an original export. Its seven refusal controls test identical/overlapping ranges, readonly output, inaccessible input and three backing mismatches. These are caller refusals with zero HIA entries. They do not claim that the exported wrapper checks pointer authority.

## Guard observations and complete saved results

For permitted calls, input is a PROT_READ page and output a read/write page, both surrounded by PROT_NONE pages. Placements touch the page start, touch the page end, or use an unaligned offset1. The complete input mapping and all output bytes outside the declared view are compared with retained originals. Invalid shapes still use valid backed, disjoint views and must return status1 with all output bytes unchanged. Guard observations do not establish exact instruction-level load counts or all-domain memory safety.

The C harness contains no numerical expected results. It reads an exact bounded binary fixture, makes one target call per ordinary record, and emits complete input/output hex, status, guard observations and counters. Every original JSONL row and the final EOF are compared by the separately frozen Python integer reader. Native u64 values are never JSON floating-point numbers.

## Composition

A composition starts by calling READ on the captured global value, then calls the COMPARE planner with that result and unchanged rhs/batch/cpu carriers. Route0 returns the planner's full signed rough comparison and makes no SUM or exact-comparison call. Route1 calls raw SUM on the same captured global plus the low32 signed local carriers, then calls exact COMPARE against the unchanged rhs. Positive-only SUM is never used for precise comparison, and route1's zero placeholder is never reported as equality.

The integer oracle independently checks low32 conversions, uint32 product wrap before zero extension, strict threshold comparison, MIN's wrapped absolute-value route, full signed ordering instead of subtraction-sign ordering, final-only positive clamp, modular sums, and retry replacement of low32 while retaining high32. A finite wrong-formula witness set detects five named mistakes without executing mutated native targets.

The literal recipe has 14,784 planned records: 14,271 ordinary calls including192 shape refusals,168 caller borrow refusals, and345 conditional compositions. These were the original source-arithmetic counts. The preserved local run subsequently completed all14,784 records,15,231 original native entries and15,744 checked rows, with135 slow and210 fast compositions. The independent reader checked every original row and EOF. All permitted export calls cover all three placements; alias-refusal controls1/2 use fixed offsets64/65 repeated under the three placement labels.

## Preservation and scope

The future once-CI will retain complete original fixture bytes/inventory, C source and all preprocessed/assembly/object/build products, exact original process streams, invocation ledger, environment before/after observations, checked rows and original reports. The four original HIA objects are checked before and after C link and native execution. Existing 96-member,64MiB member,128MiB complete-task and24MiB aggregate base64-log bounds remain unchanged.

This package describes finite native tests of ordinary captured data. It does not authenticate CPU identity, an actual CAS failure, lock ownership, IRQ state, migration, a live counter error bound or kernel execution. ADD's original C MIN/overflow obligation and SUM's original C intermediate-overflow boundary remain distinct. Prior COMPARE arithmetic/C evidence is bound as existing evidence, not rerun here. The numerical recipe's wrapping values do not enlarge live-kernel qualification.

## Preserved naming failure and exact correction

The first attempted GCC build failed because the original private enum name MAX_INPUT expanded to the system header macro255. That failed source, preprocessed file, streams and complete archive remain preserved. The only C source correction prefixes MAX_RECORDS/MAX_INPUT/MAX_OUTPUT/MAX_FIXTURE with PCNV_:17 token occurrences,85 added bytes, and an exact inverse to the original17,095-byte source. Numeric literals, all other source bytes, flags, reader and four objects are unchanged. The baseline source review remains historical; a separate narrow independent review covers this correction. The local result does not replace the future CI receipt or claim live CPU, CAS, locking or kernel integration.
