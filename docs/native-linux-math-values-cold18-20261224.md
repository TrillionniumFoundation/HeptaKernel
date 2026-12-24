# Exact remote cold replay of eighteen ordinary pure math families

Pinned replay head: e63697b4e7208c6f13840bff0f9978925f090c7a; original base main: 0ceea750ea6e5cbf1530f752a7de2473d6ed5eb8. A fresh filtered no-checkout Git clone and sparse checkout of 147 changed paths plus the two pre-existing sqrt dependencies recovered 149 exact remote blobs. Git object and SHA-256 identities are preserved in validation/native-linux-math-values-cold18-20261224/paths.json. This extends and preserves the separate prior fourteen-family receipt, whose replay head was 3c5ae0db4ba4ecc0d548c55da7f26499c851baef.

All eighteen actual original C/native HIA numerical test families were re-executed from the separately retrieved remote checkout with pinned compiler SHA-256 f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07, two simultaneous workers, clean compiler/reference/mutant object outputs and exact comparison corpora. Every suite exited 0 and all eighteen regenerated receipts are byte-identical to the corresponding committed receipt. This includes the recently consolidated polynomial direct shared mult_frac/signed-division caller, the full prior reference receipt unchanged, and new narrow divide, alignment and signed/unsigned fractional/absolute helpers. The older fourteen-family evidence remains valid at its own exact head.

Reproduce from a separate exact-head checkout using:

    python3 tools/replay_linux_math_values_v2.py --checkout /path/to/pinned/checkout --compiler /path/to/compiler --build /path/to/scratch --workers 2

The sparse checkout must include all manifest paths; --verify-only verifies exact head and every path's blob and SHA-256 identities without executing the test suite. The runner compares every output to original committed receipt bytes and the complete expected aggregate.

Scope: ordinary x86-64 userspace arithmetic only. The per-family strict vs kernel-wrap, native128 vs fallback, bounded slow-iteration, generic versus x86-defined, and mathematical-versus-original numerical domain limits remain explicit. No live kernel caller, real device, driver/privilege, network, cache/RCU, full architecture or production adoption is claimed.
