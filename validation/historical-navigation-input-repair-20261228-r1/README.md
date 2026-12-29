# Historical navigation input restoration and saved replay

This publication records restoration of missing inputs for the previously qualified, read-only `linux_rbtree_traverse_v1` evidence. It adds no new HIA implementation and no new compiler, native subject, Linux C oracle, library-load or guest execution. Full Linux rewrite acceptance remains **HOLD**.

## Observed sequence

| Phase | Durable job | Result |
| --- | --- | --- |
| Restore three original compiler-profile record paths | `1a2c182c654-49c7-14f69` | Exit 1 after the three exact files were restored; qualification then identified a missing frozen `src/hia_view_prelink.hepta`. The original failure report is retained. |
| Restore the full frozen navigation input closure | `1a2c1862f75-49c7-14ff5` | Exit 0; fifteen additional missing files restored, all 299 original logical files matched the retained archive, existing files were unchanged, and the shared qualification dictionary equalled the original successful build. |
| Run the original guarded public Make saved-record verifier once | `1a2c18884a3-49c7-15058` | Exit 0; saved replay PASS, four static-build records recomputed, twenty malformed-record controls rejected, and four execution-blocking probes passed. |

All three terminal observations are complete and durable. The first phase's failure is not overwritten by the later success. The final successful replay has separate output files, leaving the original reports intact.

The three profile inputs were recovered from the previously published binary-search evidence archive. The full navigation closure was restored from the already published [navigation evidence archive](../native-linux-rbtree-traverse-v1-20261228/evidence.tar.xz), whose SHA-256 is `8d0467f7678f94ba35fec7da68efd47c61de10fbb2cbd4af6dc134c8696bb811`. This operation restored **18 files in total**. It checked all 299 recorded logical paths, the complete archive payload identities, and four pinned external tools. Present files had to match their recorded identities; no existing differing file was overwritten.

The fifteen additional files comprise frozen admission inputs and outputs and two copies of the prelink source. Their exact names and before/after identities are in the losslessly compressed full repair report. Restoring a recorded object or source file is not a new execution of it. The two restoration programs only performed archive/file validation, exclusive creation of missing historical files, and ordinary Python qualification validation.

## Saved replay scope

The existing public Make verifier was invoked in the frozen navigation checkout with its original native report and a new output directory. It checked the recorded 17,291 ordinary correct HIA cases, 114 protected correct HIA cases, three incorrect variants, and 12,311 historical Linux C oracle calls. These are historical counts, **not new executions**.

The execution guard admitted only four exactly bound static disassembler processes and their paired process-creation events. New compiler calls, subject calls, Linux oracle calls, target-library loads and guest executions were all zero. The four static-build checks therefore do not represent four new native compilations.

The frozen checkout retains the original author identity required by its historical qualification. The separately published [strict author self-check repair](../native-linux-rbtree-traverse-author-selfcheck-v2-20261228/) has its own regression evidence and did not replace files in this frozen checkout.

## Retained files

- `restore-original-profile-inputs.py` and `restore-frozen-navigation-inputs.py`: exact programs supplied to the first and second restoration jobs.
- `first-repair-report.json`: original unsuccessful first-phase report.
- `full-repair-report.json.gz`: complete second-phase report, including all 299 before/after identities.
- `saved-replay-report.json.gz`: complete successful saved-replay report.
- `malformed-record-controls.json.gz`: complete twenty-control saved-record results.
- `terminal-process-receipts.json`: exact launch requests, actual launch responses, authoritative terminal states and full stdout/stderr observations for the three phases.
- `publication-manifest.json`: exact compressed and uncompressed byte lengths and SHA-256 values, Git blob identities and transfer-page identities.

The gzip reports use deterministic compression and were checked by a complete decompression round trip before publication. Their original bytes are retained without JSON rewriting.

The earlier [separate-copy recovery record](../historical-toolchain-records-recovery-20261228-r1/) remains an accurate record of the state at that earlier observation. This later publication documents the subsequent repair of original paths. It makes no claim that other frozen checkouts were fully repaired and does not identify a cause or actor for the missing files.

The platform-stopped mutable-tree task remains stopped, unqualified and unpublished. No action in this restoration or saved replay resumes it.
