# Compensation and rollback closure: source-only test helper maintenance

The candidate `tests/x86_ready_caller_source_support.py` extends the existing memory-only source-composition checks to the nine-source ready-selector change frozen in candidate manifest `6f465bd24303b1810e411f3917b417cd0e8539a8`. Its complete source is Git blob `61fd56f663db8070446e30f72b422f32931f6d01`, 18,475 bytes, SHA-256 `631e6339eb17b033b5a3ed645bd13c36de8049d1b4604e587ede42e4b0c54d18`.

This is a source and data relationship result. The new Python helper has not been parsed by Python or called. The old project tests, compilers, objects, targets, and guests have not been executed by this work. New object expectations and the new machine-code stack bound remain unqualified.

## Paired source set

The fixed comparison baseline is commit `512ff37e6197c3732d2e15e50c09e067d67f93f1`. All 26 complete source inputs were read through Git and their whole identities retained. The future set substitutes exactly the nine source blobs from the frozen candidate manifest, totaling 554,172 bytes, into that baseline. The other 17 complete sources remain identical. The 26-source future set contains 746,754 bytes.

The three newly paired parents are `idle_comp`, `reserved_comp`, and `rollback_compose`. The six existing downstream modules already contain the shared private `f38/f39` pair. The original three base leaves continue to use their private `f2/f3` pair. Every complete pair is compared against the same frozen canonical selector/provider bytes after explicit declaration and call-target renaming.

The helper must be paired with the new nine-source manifest. Replacing the live helper alone while retaining the three unpaired old parents would intentionally fail its source checks. This packet does not update a Git ref.

## Exact helper change

The baseline helper is Git blob `94c0313349b74024d8c880d281aba011f201f8e5`, 13,550 bytes, SHA-256 `ee9def88f56d070a78906f7d33eb2e4300db392db6de38024cace1124ee22509`. The candidate is obtained through three complete, reversible text edits:

1. Add the fixed original declaration orders of the three new paired roles to `EXPECTED_ORDERS`.
2. Add `_plain_module`, `_inherit`, and `_secondary_roles`.
3. Call `_secondary_roles` from `ready_composition` after the existing primary roles have been parsed and before comparison prefixes are constructed.

All eight original parsing, mapping, pinning, and module-checking functions are byte-identical. The original `ready_composition` body is unchanged apart from the single new call. The public API remains `ready_composition(sources)`, returning the comparison-core dictionary, the policy prefix, and the reserved-policy body remapped by 20.

The input source dictionary and all complete input bytes remain unchanged. Internal comparison cores omit the private helper suffix only after the complete module, fixed function order, public exports, local call closure, and full canonical pair have been checked. These cores are for text comparison; build paths must continue to use complete original source bytes.

## Complete inheritance requirements

The extension compares every complete inherited definition, including its explicitly renamed calls. It covers retained definitions even when a product entry cannot reach them.

| Source | Target | Complete declaration mapping |
| --- | --- | --- |
| Ordinary ready compensation | Reserved compensation | `f0 -> f2` |
| Idle compensation | Reserved compensation | `f0 -> f4`, `f1 -> f5`; shared `f38/f39` unchanged |
| Guarded reverse | Rollback composition | All eight original definitions; only `f0 -> f9` |
| Reserved compensation | Rollback composition | `f0 -> f10`, `f2 -> f11`, `f4 -> f12`, `f5 -> f13`; shared pair unchanged |
| Rollback composition | Each of the six downstream modules | All fourteen original definitions; only `f0 -> f17`; shared pair unchanged |
| Dispatch composition selection check | Each downstream `f31` | Whole function bytes equal; exactly one call to `f38` |

The helper also requires the idle-compensation public entry to call `f38` exactly once, and the reserved-compensation public call sequence to be exactly `f38, f2, f4`. No guard, atomic operation, memory operation, public ABI, or HIA profile is edited by this helper maintenance.

## Actual source and data controls

Two new JavaScript controls ran in the V8 tool environment. They treat HIA and Python source as data and do not import or execute either language's project code.

- `source-relation-method.js` produced 37 successful source checks. These cover the three complete forward and inverse edits, all eight unchanged functions, the single-call change in `ready_composition`, the import surface, and the whole identities of all nine current composer tests.
- `future-source-data-method.js` produced 471 successful data checks. Its fixed inputs include all 26 current and future source identities, the complete frozen candidate-manifest identity, and the actual full role maps of all nine composer tests. It parsed complete HIA function boundaries and call fields as text, checked full local closure and canonical pairs, and verified 34 complete inheritance relations containing 147 full definitions.

The second method also evaluated the source-string conditions required by all nine unchanged memory-only composer blocks, all eight later reserved-policy prefix checks, and both unchanged stack source assertions. It independently reconstructed the complete comparison prefixes and the retained frame-content text transformation. This establishes that those text conditions hold for the fixed future source set. It is not a Python execution result and does not establish the new helper's runtime return value.

The saved control source, exact input document, and complete results are immutable leaves in this packet. All newly created Git blobs were fetched back and compared as complete text, with byte length and SHA-256 recomputed. The 37-check and 471-check author controls both completed successfully; no failed run of those controls is omitted.

## Independent review

The complete candidate received independent source review from `ordinary32_prepare`, recorded in `independent-source-review.json` (Git blob `ecf2f500383ab6849a208f398ae39f709a6eb981`). The review found no source blocker. It separately confirmed the three exact inverse edits and nine complete additional parent-function mappings.

The independent review preserves its own initial control-framing failure: one inserted separator LF was omitted from the inverse span, leaving one extra byte. The reviewer corrected the span definition and passed the check without changing the helper. The initial failure is retained in the peer JSON. That review also performed no Python parse, helper call, old test, compiler, target, or guest execution.

## Remaining object and runtime boundaries

The current nine composer source blocks and both stack source assertions are unchanged. No test file is modified by this source-only packet. The existing fixed object digests still describe earlier outputs.

The separately frozen next-nine scope lists exactly 23 digest literals in ten tests: ten references to the idle-compensation object, seven to reserved compensation, and six to rollback composition. They can be updated only from the complete outputs of the new compiler pairs. This packet supplies no replacement digest. The fifteen existing `None` entries for the six deeper modules remain `None`; dynamic parent-object receipts remain in place.

The prior first-batch stack analysis of 15,136 bytes against a 15,352-byte declared limit applies to its own exact old object. It is not transferred to any new object. A source-prefix relationship does not measure stack bytes. New machine-code bounds, asynchronous exceptions or interrupts, external pointer aliasing, nested calls, and runtime behavior remain outside this result.

The completed selector source and finite scalar qualifications are not multiplied into additional Linux component counts by this maintenance. All previously stopped ordinary32 loader, owner, native, guest, and unknown execution paths remain stopped.
