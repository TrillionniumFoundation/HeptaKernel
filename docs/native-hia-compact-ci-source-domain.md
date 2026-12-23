# Compact CI producer source domain — 2026-12-23

The compact release workflow now builds its disjoint producer inside the same
selected source tree that validates and consumes that producer. The released
compact compiler remains pinned to
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`; its original 53-file manifest,
release lock, compiler bytes and qualification requirements are unchanged.

## Failure and correction

The failed [main workflow run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51297712806)
first built disjoint from the current checkout, then restored the compact
release and ran its bootstrap there. The disjoint bootstrap includes root
toolchain locks in its source report. The current producer therefore recorded
`compatibility/hia-irq-switch-toolchain-lock.json`, which is absent from the
released compact source domain. The released validator correctly refused to
read a file outside that domain, raising `FileNotFoundError` before any compact
compiler generation.

The [workflow](../.github/workflows/native-hia-compact.yml) now selects and
materializes the release first, invokes
`selected/tools/bootstrap_hia_link_disjoint.py`, and then invokes
`selected/tools/bootstrap_hia_compact.py`. Candidate branches use the same
ordering with their selected current tree. Core and kernel bootstrap still
use their original pinned upstream sources and locks. No producer report or
release input is rewritten to make the domains agree.

## Actual regression campaign

The retained campaign started with fresh Core and kernel bootstraps. It then
executed the exact Python block extracted from the changed workflow, in an
isolated directory containing the real pinned release and native dependencies.
The workflow block was not replaced with a model or mocked subprocesses.

| Check | Recorded result |
| --- | --- |
| Original released-source controls | Three positive and 20 refusal controls pass; no compiler or subject execution |
| Original compact materialization | All 53 source identities and the separate release lock pass original readback |
| Old mixed-source composition | A newly built current disjoint producer reproduces the original missing-lock failure; zero compact compiler stages |
| Corrected disjoint composition | All four native compiler generations match; 27 source inputs instead of the current tree's 28 |
| Machine-code comparison | The current and released disjoint compilers are byte-identical in all four generations; the difference is their source domain |
| Corrected compact composition | All four 867,375-byte native compiler generations match the original release |
| Original compact qualification | 204 native subject calls and 24 compiler-entry calls pass; the full stable qualification equals the released lock |
| Final readback | Original compact validation and original released-source materialization verification both pass |

The only extra current-disjoint input is the IRQ-switch lock named above.
The compact compiler SHA-256 remains
`cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`.
The source-input digest remains
`7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
The original release-lock digest remains
`7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac`.

The [retained summary](../validation/compact-ci-source-domain-20261223/summary.json)
binds the exact executed workflow block, current driver snapshots, original
reports and complete archived observations. The [complete XZ archive, stored in two byte-identical parts](../validation/compact-ci-source-domain-20261223/README.md#archive-reconstruction)
includes the two upstream worktree source snapshots, freshly rebuilt native tools, the complete
compact campaign, the expected negative control, and original command streams.
Each member is read back against its recorded type, size, mode and digest;
the source-control fixture's one relative symlink is checked by its target.
Upstream Git object databases are excluded from that archive.

This campaign closes the reproduced compact CI source-domain failure locally.
A successful remote workflow conclusion belongs to its own published commit.
The campaign executes no privileged subjects or guests and changes no Linux
syscall or whole-kernel completion status. Full Linux acceptance remains HOLD.
