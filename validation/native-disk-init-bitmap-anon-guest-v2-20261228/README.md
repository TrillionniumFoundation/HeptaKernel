# Configuration-owned HIA guest qualification

## Current complete qualification

The new nineteen-object build and its own eight recorded executions pass the strict independent reader. The complete archive includes 280 frozen v2 source inputs and 333 v2 build artifacts, the full 18-object base build with 268 source inputs and 683 artifacts, all 44 new execution files, semantic replay and the earlier literal-image comparison diagnosis. All 1,065 regular archive members (41,239,854 bytes) were indexed and read back.

| Verified observation | Count |
| --- | ---: |
| New QEMU boots, PC/Q35 × 8/16/32/64 MiB | 8 |
| Complete positive lifecycle cases | 6 |
| Low-memory refusals | 2 |
| Native entry records | 70 |
| HIA configuration entries | 6 |
| Full 4 KiB page records | 192 |
| Complete page bytes checked | 786,432 |
| Semantic corruption controls refused | 300 |

The 408 provider events in the semantic report are predicted events, not separately instrumented calls. The replay itself invokes no compiler, subject entry or guest.

- [strict-complete-v2-evidence.tar.xz](strict-complete-v2-evidence.tar.xz): complete new builds and new execution evidence, 1,238,096 bytes; SHA-256 `be21e83e0c15dee1552265d4991c939b2861ab6b075a178edc594c12f490b3ca`.
- [strict-complete-v2-archive-index.json](strict-complete-v2-archive-index.json): every regular member's original path, size, SHA-256 and Git blob identity.
- [strict-complete-v2-delivery-receipt.json](strict-complete-v2-delivery-receipt.json): build, execution, replay and frozen-source identities.
- [strict-complete-v2-summary.json](strict-complete-v2-summary.json): reader outcome and complete original execution-file inventory.
- [strict-complete-v2-source-identities.json](strict-complete-v2-source-identities.json): the eight published source files, verified byte-for-byte against the frozen build inputs.
- [strict-complete-v2-machine-difference.json](strict-complete-v2-machine-difference.json): exact reason the original historical-image bridge was refused.
- [source-recovery-report.json](source-recovery-report.json): seven recovered candidate sources checked against the original recorded hashes.

The new ELF32 SHA-256 is `dbc6d7bf5ee2781b308a41fad039713ec77d0e97fc89b9f03cd8deb9d5e62829`. It differs from the original historical image in ELF metadata and a zero-file-length segment offset. Its native objects and loaded code match, but the literal-image bridge stayed refused. The current qualification therefore uses the new image's own eight executions and does not count historical boots toward this matrix.

Design, actual stack bounds and reproduction instructions are in [the v2 design note](../../docs/native-disk-init-bitmap-anon-guest-v2.md). This remains an isolated single-BSP CPL0 lifecycle; default-runtime installation and full Linux acceptance remain open.

## Historical execution preservation

This checkpoint preserves the original eight executions of the 19-object
bitmap/anonymous guest. It was published after the first execution workspace
went offline; the raw observations and execution inputs remained available on
the separate AI MAX host.

### Original execution

PC and Q35 each ran at 8, 16, 32 and 64 MiB. PC/32 MiB ran once as an initial
check; the remaining seven cases ran once afterwards. Every QEMU process
returned 33 with empty stderr and a complete `HKANON02` / `HKDONE01` observation
stream. Preserving, transferring and replaying these observations adds zero
new guest executions.

| Preserved input | Bytes | SHA-256 |
| --- | ---: | --- |
| `guest32.elf` | 526,756 | `ab1ecdf97101f9d1f53c6a81b577dd84894ea4bcdbea3deb574f05b9f74d7594` |
| Original build report | 230,321 | `58babf4c146af2481f1b2811a03f2e502382cd03a8ea87781122cee85c080b9c` |
| Original runner | 5,737 | `664835c1b360ce794dee6062ef127a3ee74a3bd45b40906a50ec98fed9d716b3` |

The two durable host jobs were `1a2bb411b5d-49c7-467f` and
`1a2bb43a3a6-49c7-46dc`, both authoritatively completed with runner exit zero.
The 8 MiB traces contain 546,773 bytes each; each positive-memory trace contains
2,525,701 bytes. The original reports, per-case commands/results, stderr,
compressed complete stdout and runner snapshots are retained without edits.

### Files and verification

- `config-guest-v2-input-v1.tar.gz` retains the exact ELF, original build report,
  runner and original input manifest.
- `config-v2-smoke-v1-evidence.tar.gz` retains the single PC/32 MiB execution.
- `config-v2-matrix-remaining-v1-evidence.tar.gz` retains the other seven cases.
- `execution-preservation.json` records every archive member's complete size
  and SHA-256, the original execution identities and the eight-case inventory.

The preservation process checked all regular archive members, original raw
stdout identities, compressed/raw equality, exact result/command receipts,
empty stderr and the complete nonduplicated matrix. The archive Git objects
were also checked against their original file bytes before branch publication.

### Qualification and recovery scope

The later remote [semantic recovery report](semantic-recovery-matrix.json)
passes all eight retained traces: 70 native entries, 192 complete page records
and 300 semantic corruption controls. It binds actual ELF geometry, loaded
segments, configuration requests, original process inputs and all opened oracle
sources. Its explicit scope is a trace-only semantic recovery. It adds no
execution and does not claim that the original complete build tree was restored.


Before the outage, independent PC/32 MiB semantic replay passed all eleven
native-entry records, 32 complete page observations and 46 semantic corruption
controls, including the HIA configuration's exact 256-byte write boundary and
unchanged state outside it. The final eight-case semantic aggregation was
still running when the original executor disconnected; that original aggregate's
terminal result was not observed. The new recovery report above is separately
attributed.

The input archive does not contain the complete original 333 build artifacts
or all 280 captured source files. The original local task directory was absent when the executor returned.
Recovered sources and new complete builds are validated separately, preserving
the original report rather than manufacturing missing historical artifacts. These retained executions must not be presented as
an already completed full-build archival qualification.

The preceding complete 18-object qualification is preserved in
[the v1 evidence directory](../native-disk-init-bitmap-anon-guest-v1-20261228/README.md).
The separately qualified HIA configuration source and ordinary-native evidence
are in [the configuration component](../native-disk-init-bitmap-anon-config-v1-20261228/README.md).
This remains a single-BSP CPL0 guest. Default-runtime adoption and complete
Linux acceptance remain open; `full_linux_acceptance` is `HOLD`.

The exact historical trace-only reader is retained as [historical-trace-recovery-reader.py](historical-trace-recovery-reader.py); it remains separate from the strict full-build reader shipped under tests.
