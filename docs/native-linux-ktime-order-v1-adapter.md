# Supplied-value ktime ordering case adapter

This independent adapter exposes the existing ordering corpus in the scalar case
shape used by the ordinary observer. It preserves all 8,475 cases, their order and
identities, and the 2,825 ordered argument pairs. It introduces no new HIA logic,
model stimuli, buffers, clock access, or machine-code execution.

## Interface

`tests/linux_ktime_order_native_cases.py` is both the future case module and the
future reference module. It exports:

- `EXPORTS`: the original three names in their original order.
- `selected_cases()`: rows with `id`, `entry`, a two-integer `args` tuple, and
  `output_index=None`.
- `expected(case)`: the independent integer model's complete raw-u64 result and
  the unchanged argument tuple.
- `corpus_summary()`: measured counts and the mixed result-code description.

Each argument is an exact Python integer in 0..UINT64_MAX. Booleans, coercions,
out-of-domain integers, mutable argument lists and output views are rejected.
The adapter recomputes the expected result through the original independent
reference and checks each retained original golden. It rejects repeated case IDs,
repeated export/argument vectors, and changed result-encoding labels.

The compare result remains code 1: Linux int -1 is explicitly sign-extended and
transported as UINT64_MAX. That value is comparison data. The predicates remain
HIA bool, code 5, with exact full-word integer results 0 and 1. No masking or
Boolean coercion changes the observed return value.

## Metadata changes

The author adds only three metadata expressions: `local_path` aliases for the
five existing full Linux files, the ABI's `linux_reference` commit/lock mapping,
and `canonical_result_values=[0,1]` for the two bool exports. Existing path keys,
upstream identities, original function text, complete HIA bytes and all other ABI
fields remain unchanged.

The HIA remains Git blob
`75c9d406932ce08f9b860eca087eb98d181d1707`. The reference, original cases, text
interpreter, original documentation and all 19 original controls remain byte
identical to the published source cohort. The author's declared original closure
still contains 17 files; this separate adapter audit includes the three added
adapter/control/documentation files for a complete 20-file closure.

## Source verification boundary

The proposed isolated audit runs the 19 unchanged source/model/text-IR controls
and 10 adapter controls. The adapter controls check every retained case, literal
signed boundaries, full-width integer JSON transport, invalid shapes and words,
changed goldens and duplicate identities, the exact mixed ABI, and all five
unchanged Linux files. At preparation time this new 29-control request has not
been executed. Its later authoritative result belongs in a separate evidence
receipt without rewriting the frozen preparation source.

The preparation uses the current units adapter as an interface example, but does
not import it or the shared native observer. The prospective generic registration
would use this one adapter for both the cases and reference roles. Registration,
exact-source mixed u64/bool static admission, object compilation, linking, stack
qualification and actual return observation remain separate future work. This
change does not edit shared native/helper/static gates, Make targets or workflows,
and carries no new compiler, decoder, gate, library-load, native or guest credit.
