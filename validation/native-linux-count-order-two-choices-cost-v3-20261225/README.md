# Direct fixed count-order versus original caller + fixed provider: matched choice

This cost-only comparison joins three separately qualified original-sized anonymous numerical two-object graphs: old caller/old provider, direct fixed-stage caller with original provider retained, and unchanged original caller with fixed-stage FLS provider. Both candidate semantic reports are pinned. All three graphs pass all seven original 16 KiB conservative stack gates before any actual timing. The direct variant and fixed-provider variant each retain their original separate ABI/history; no graph is shrunk. Exact original LP64 C, common function-pointer caller, 12,828 original rows, exact within-width order and checked reference results are identical across measured arms.

Two independent CPU8-affined ABBA/BAAB observations each use 5,644,320 timed checked calls and 153,936 prechecks. Hot median factors:
* Direct / original improvement: 32-bit 2.656x / 2.901x; 64-bit 2.898x / 2.862x.
* Original caller with new provider / original improvement: 32-bit 3.001x / 2.829x; 64-bit 2.457x / 3.363x.
* Direct versus provider candidate: direct is 1.261x / 1.241x faster for 32-bit and 2.915x / 1.372x faster for 64-bit in the direct paired observations. First-pass choice is mixed.

The different ordered pair measurements cannot be combined as algebraically interchangeable absolute timings. New direct remains 3.98–5.88x slower than the original O2 C on these C-paired observations; fixed-provider candidate remains 5.41–7.04x slower. The direct candidate has the smaller conservative caller stack bound, and remains attractive for this independent numeric entry, while the provider candidate is useful for explicit retained original callers. This is not default or kernel/production acceptance. All variants and exact raw evidence retained, no actual system or resource use.
