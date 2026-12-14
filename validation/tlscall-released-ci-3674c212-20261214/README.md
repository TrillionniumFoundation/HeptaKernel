# TLS-call released CI: 3674c212

[Run 49412236856](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49412236856), attempt 1, and [job 152090342876](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49412236856/job/152090342876) completed successfully for source `3674c212e06ffd0466b3c8803ec6c21f128fe2be`, tree `40b88805266e13d8c7b7fc85437a42f8345ddada`. The job ran from 2026-12-14T22:46:20Z to 2026-12-14T22:48:19Z (119 seconds). Every reported step succeeded.

This is the **released** campaign. Its original receipt says `released: true`. Candidate and released observations remain separate executions: this run contains **84 new ordinary caller entries**, and is not a combined 168-call matrix.

## Observed qualification

The campaign produced two byte-identical bridge executables and four byte-identical full compiler executables. The full compiler is **890,814 bytes**, SHA-256 `47bbf68b9567fb1884090dfefb5946c8d1fd14d240f5a9c57f20b72ec8a1edd4`; the bridge is 856,231 bytes, SHA-256 `ec5b6783b1d37e756145f98f1dac3d0a3d4dc9893d5279fe363e44ffbfd9397d`. The full authoring shape is 139 functions, 1,905 blocks and 10,204 instructions.

The receipt reports preservation of **26 complete old-profile objects**, equality for **40 old-profile refusal inputs**, **60 source refusals**, reproduction of the complete old disjoint compiler and **24 unchanged old locks**. Refusal inputs were compiled without executing their objects.

The ordinary transport used 42 fully allocated roots, each reused for a second call: **84 caller entries**, 86,016 root bytes and 10,752 ordinary canary bytes compared. **252 arithmetic-double entries and 84 ordinary-copy entries are attributed to the fully bound sequential caller control flow; they are not independent provider-entry counters.** Complete loaded text was compared before and after the calls. The component stack requirement is **13,504 of 65,536 bytes**, retaining the minimum multiple of 3 and 4,096-byte reserve.

The receipt reports **zero real privileged terminal calls, zero real privileged provider objects loaded, zero guests, zero protected/invalid-memory probes and zero modified-machine-code executions**. It does not qualify hardware TLS, physical ownership, real usercopy, a mixed privileged native prelink gate, default syscall 158 or the full runtime. `runtime_qualified` and `default_syscall_158_integrated` remain false; full Linux acceptance remains **HOLD**. Original kernel-bootstrap counts are kept separate from this run's new ordinary calls.

## Source and lock readback

This collection independently read and SHA-256 checked **59 project file bodies (1,354,548 bytes)** against the receipt and immutable Git blobs. All **2,988 source rows** were checked against complete, untruncated Git trees: 59 project, 1,456 author-checkout and 1,473 kernel-checkout rows. Every row's path, blob, mode and byte length matched. Upstream file bodies were not all independently downloaded by this collector.

The exact 21,222-byte candidate-lock text has SHA-256 `569522343333a3d6be0ddc5a150d4baaa59eeb21307415342e6689326a897c8f`. The candidate log, released log and frozen lock at `3674c212` are byte-identical. The 24 preserved lock bodies were independently checked. This comparison does not relabel the candidate run as released.

## Retained original evidence

| Item | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete decoded job log | 2747239 | `9016c5d6c34c154d8de870456eb274faa63e345dc5bac77ea11530686a6cf172` |
| Exact printed CI receipt plus LF | 2592260 | `1851689fc569c58b6ca5b3a26a89be7b2e7b4544401e74a183ebde34b2fd3820` |
| Original Actions artifact, ID 16819480534 | 34528703 | `2f2530b984598054449f23ce7e0a09b09900181d9c6ae3d8bc36055b890a2d81` |

The receipt is the exact JSON text between the original log's BEGIN/END markers at lines 1570 and 1572, plus one LF. The complete timestamped log remains unchanged. Artifact metadata and upload-log identities agree; [artifact 16819480534](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49412236856/artifacts/16819480534) expires at 2026-12-28T22:48:07Z. **This collector did not independently download or rehash the ZIP or its members.** The original CI recorder's 3,520-file reread inventory is retained in the full receipt.

`manifest.json` hashes all other evidence files. The original run/job/artifact/commit JSON, lock text, source readback, complete receipt, other printed JSON observations, step timings and five-file static review are retained. The collector executed no compiler, subject or guest and moved no ref.
