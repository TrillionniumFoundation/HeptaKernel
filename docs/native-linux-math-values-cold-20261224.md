# Exact remote cold replay of fourteen ordinary pure math families

Pinned replay head: 3c5ae0db4ba4ecc0d548c55da7f26499c851baef, base main at 0ceea750ea6e5cbf1530f752a7de2473d6ed5eb8. A fresh no-checkout filtered Git clone and sparse checkout of 115 changed paths plus the two pre-existing sqrt dependencies recovered 117 exact remote blobs. Git blob and SHA-256 identities are preserved in validation/native-linux-math-values-cold-20261224/paths.json.

All fourteen native test families were re-executed on that independently retrieved checkout with the pinned ordinary compiler f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07, two simultaneous workers, separate temporary native objects, original C builds and model comparison corpora. Every generated receipt matched its committed counterpart byte-for-byte. The aggregate records exact test and receipt paths and digests, including separate domain and negative-control evidence in each individual receipt.

Reproduce from a separate checkout of the pinned head using the script from this later evidence commit:

    python3 tools/replay_linux_math_values_v1.py --checkout /path/to/pinned/checkout --compiler /path/to/compiler --build /path/to/scratch --workers 2

A sparse checkout must include all manifest paths. The script first checks exact remote tree and content identities before execution; --verify-only checks the identities without running the numerical tests. It does not touch main or any production state.

This is ordinary x86-64 userspace arithmetic consolidation evidence. All individual scope limitations remain; no live Linux kernel, privilege, driver, network, cache, full-architecture or production adoption is qualified by this aggregate.
