# Ordinary integer-square-root native adapter candidate

This is a new, independent source and synthetic-data candidate for the two published supplied-word integer-square-root exports. The complete original SOURCE20 and its 34 inputs remain unchanged. No preparation, data suite, compiler, decoder, gate, native load, native call or guest has been started for this adapter.

## Fixed source basis

The published source basis is commit `3be8a27355936a69d3583cce2a32c43123ed6e9b`. The original HIA is `890bf1f86f1b5bf55ad7a501a67d93d79ab16222`; its ABI is `d7a4a7bf1b41e7e82921fcc522812b0166023ca2`. The independent reference `2457d70c6739aa3312dc8c6f53d39ec805ba33d6` uses wide-integer square comparisons and binary search. The original case source `cd00fd34e4a90edfb9a966709c2fe2b2dfc47c2e` is retained byte for byte.

Linux is pinned to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The source lock contains 17 explicit Linux local paths. The author has 25 total data pins, including all 17 Linux files plus the existing compiler, profile lock, complete parent, literal and inverse data. The adapter copies every complete pin row in its original order and validates bytes, SHA-256, Git blob and mode. It does not select dependencies by an optional repository field.

## Scalar interface

| Export | Full supplied carrier | Source interpretation | Result |
| --- | --- | --- | --- |
| native_linux_int_sqrt32_v1 | One raw u64 | Low 32 bits | Floor root, exact u64 integer in 0..65535 |
| native_linux_int_sqrt64_v1 | One raw u64 | All 64 bits | Floor root, exact u64 integer in 0..4294967295 |

Both original ABI records have parameters [1], result code 1, effect mask 8, one register word and contract 1. Checked right shifts retain the existing trap effect. There are two records, two exports, zero imports and relocations, zero buffers and **32 + 320 × 2 = 672 metadata bytes**. Static helper `8ee2dcae191015a71a8301a4559e853da09a16a6` is unchanged.

The 32-bit profile is a numeric conversion model executed, if separately authorized, in the ordinary host ABI. This candidate does not assert execution of a 32-bit machine ABI.

The adapter passes the original full u64 value to the independent reference. It does not pre-mask the stored argument. Oracle results must have exact Python type int and fit the selected root range. Bool, float and integer subclasses are refused. Results, including 0 and 1, remain integer data.

## Complete corpus

Each original row retains its exact label, entry, arguments, ordering and duplicate stimuli. The mapping adds id equal to label, tuple args equal to the original arguments, output_index=None, and a source-origin field.

| Export profile | Original cases | Planned offsets | Planned ordinary calls |
| --- | ---: | --- | ---: |
| 32 bits | 7,681 | (0,) | 7,681 |
| 64 bits | 7,681 | (0,) | 7,681 |
| Total | 15,362 | (0,) | 15,362 |

The count is not multiplied by eight. Existing campaign_alignments already returns (0,) for scalar-only signatures. There are no allocation roots and the planned complete root span is zero bytes. A future ordinary host phase must preserve full u64 arguments and returns, original attempted/returned observations and the existing saved-verification protocol.

The independent arithmetic count per export is 48 literals + 4,096 low values + 192 bit-boundary values + 785 valid square-boundary values + 2,048 deterministic raw words + 512 high-word aliases = 7,681. The source cases themselves are not executed by the preparation of this Git candidate.

## Private runner and full provenance

The private data fixture is based on published shared23 runner `5b3cfed0879095ee570e2cafd629322562af6d92`. Its five complete position-bound edits are:

1. Add the int_sqrt component stem.
2. Route both corpus and reference module names to the independent adapter.
3. Include the adapter's full 25 author data paths in source_paths for this component.
4. Reuse the exact strict encoded-argument block from the actual Hweight R3 private runner.
5. Reuse its exact-list roots gate.

The complete validate_observation function is byte-identical to actual Hweight R3 donor `12bd4bf45aa9c22c8f0d71d792487c415872399d`. That donor is retained as an additional published data input at its existing fixture path. It is not imported as a module.

Of the 38 existing top-level functions, only source_paths and validate_observation differ from the public parent. All other 36 whole functions and the complete GuardedRoot class are unchanged. The original campaign_alignments, compiler, loader, gate, ABI/ELF admission, whole text binding, stack analysis, build, host and saved-verification bodies remain unchanged. Existing registry entries and kstrtoull handling remain present.

The strict argument schema requires an exact list of equal length and exact dictionaries; scalar entries contain only an exact int word in the complete u64 range matching the original value. Buffer entries, if present in historical components, require exact string hex and complete byte equality. Roots must be an exact list. The new component has no roots.

All parent files and full forward/inverse edits are retained. The nine-edit adapter proof restores the complete actual Hweight scalar adapter `3f1c5df596f23e6d3d7f6762d91e255527e23d51`. The 19-edit control proof restores the complete actual Hweight R3 controls `1d944ce283c8188dc7eaeb99cbe4d4dc490961eb`. The checked-pin function remains byte-identical to the reviewed parent `260e81750ec351e195ef44fe93aa4e989681fb17`.

No shared production runner, launcher, Makefile, workflow, compiler, profile, stack limit or native policy is replaced by this candidate.

## New source and data qualification

The planned source cohort contains **47 explicit files**: all 34 original int_sqrt source inputs, the existing complete Hweight strict-observer donor, and 12 new adapter/control/document/proof/fixture files. This count is a frozen source-control plan, not a measured native build closure.

The new suite has 16 methods. It extracts only the eight named pure native functions and two static record functions into isolated namespaces. It does not import either complete native module or rerun the original SOURCE20 or typed interpreter. A separately reviewed outer barrier must confirm that boundary during any later execution.

| Original output stream | Planned rows | Coverage |
| --- | ---: | --- |
| observations.jsonl | 15,362 | Every original case through the pure scalar observer |
| goldens.jsonl | 96 | Every original literal through the adapter |
| refusals.jsonl | 70 | Invalid carriers, original mappings, result types/ranges, records and pins |
| domain.jsonl | 568 | 56 strict observer refusals and 512 independent square inequalities |

The observer witnesses directly exercise bool/float arguments and results, wrong alignment/identity/full words, invented roots, and empty dictionary/string roots. No preceding Python dictionary inequality is used to decide whether a bool/0 or float/0 witness is tested.

For each of the two profiles, 256 independently constructed values verify the defining condition r² ≤ normalized_word < (r+1)² while retaining the original full argument. Additional fixed witnesses distinguish 2^32 and 2^63 under the low32 and full64 profiles and check both maximum roots.

The future data entry is:

    python3 -I -S -B tests/test_linux_int_sqrt_native_cases.py --output /fresh/absolute/output

This is a reviewable command description only. No execution request is issued by this source package. Any output must be fresh, canonical and outside the staged checkout; original before/after identities, all 16 outcomes, streams and JSONL bytes must be retained. Preparation and execution require their own exact reviewed requests and actual root-controlled starts.

Current qualification is **candidate only**. Original SOURCE20 and Hweight source/native results remain separate evidence; they are not counted as int_sqrt adapter or machine execution. The full native closure, tool snapshot, compilation, stack measurements, host calls and saved verification are still unmeasured for this component. Full Linux acceptance remains HOLD and default runtime integration remains false.
