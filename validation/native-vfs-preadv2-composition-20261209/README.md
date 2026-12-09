# Native preadv2/pwritev2 composition: complete originals

**PASS within the bounded stable-window RAM contract; full Linux acceptance HOLD.**

The final report is `campaign/report.json`, SHA-256 `b0b92fd6621e3a10eb15e069e57eaa3d2b96f13cf6a39759eb41b691223ca98e`. It records 3,558 native full-byte comparisons, 2,622 actual Linux 6.18.64 raw syscall comparisons, 26 protection probes, 13 detected compiled adapter controls, six detected compiled owner controls, and 492 directly executed owner receipt cases. Fourteen compiled receipt/plan/mode damage variants produced 54 defined-field refusals under read-only publication roots and two allowed undefined write-reply-tail changes. The compound missing-final-owner-validation control was also detected.

The exact root sizes are **224 / 33288 / 9024**. The new RWF owner is a separately modified version. The original owner, positional/vector providers, earlier 17 standalone preadv files, earlier nine preadv guest files, and original locks are unchanged by this change. The adapter accepts RAM-applicable HIPRI, DSYNC, SYNC, APPEND, NOAPPEND, and NOSIGNAL. NOWAIT, ATOMIC, DONTCACHE, general address spaces, general faultable copying, concurrency, and general Linux acceptance remain open. This standalone campaign contributes **zero native guest executions**.

`raw-campaign-originals.tar.xz` contains **4,963 original files**, totaling **230,998,488 uncompressed bytes**. The compressed archive is **8,683,872 bytes**, SHA-256 **`97589d30d35663a2b29b017ba043a9c1cf30739bac80b16f64c1d54522d9ceb3`**. Every member was reopened and checked against the size and SHA-256 recorded in `artifact-index.json`.

The archive contains:

- `campaign/`: the entire final successful workspace, including every frozen source input, both native compiles of every production/control object, sealed gate/link/load receipts, Core provider oracles, full native before/after recordings, full Linux input/output, page-protection fixtures and process output, owner controls, and direct owner receipt observations.
- `earlier-parser-refusal-r0/`: the complete earlier campaign. All 3,558 native/model comparisons and 26 page-protection probes passed; the Linux program executed all 2,622 calls, but a test parser stride error stopped comparison after the first row. That test-only error was corrected for the final campaign; the failed campaign remains failed.
- `earlier-compiler-refusal/`: the initial source draft refused for a duplicate SSA identifier. No successful native compilation is claimed for it.
- `earlier-canonical-span-refusal/`: the first linked build and its full recorded smoke refusal. A draft passed a 9,008-byte canonical span where the owner requires 8,992. It refused without publication. The corrected preliminary build is retained separately.
- `early-188-call-raw-abi-probe/`: the preliminary raw R9 ABI/error-order input, output, and observations. Its source was reconstructed by reversing a later report-field extension; recompilation was byte-identical to the retained original executable, with that distinction explicitly recorded.
- `campaign-launch/`: retained launch output and draft/archive scripts.
- `toolchains/`: the exact Core, Views, and Disjoint compiler executables used by the campaign.

The full scratch reference reuses the new owner and original provider algorithms, compiled separately with Core and orchestrated by Python. Import-only scratch behavior and visible object/vector state have independent Python models. Actual Linux comparisons check entire file and user content, alias cursors, original OFD append flags, and raw register behavior. Linux 7.3.4 source is fixed and retained; actual host execution was Linux 6.18.64 and is labeled as such.

See [the implementation and contract](../../docs/native-vfs-preadv2-composition.md) and `summary.json` for counts, limitations, identities, and reproduction. The complete unified owner patch is retained at `docs/patches/native-vfs-preadv2-owner.patch` and verified by the builder against both full source versions.
