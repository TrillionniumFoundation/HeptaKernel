# Retained configuration-owned guest executions

This checkpoint preserves the original eight executions of the 19-object
bitmap/anonymous guest. It was published after the first execution workspace
went offline; the raw observations and execution inputs remained available on
the separate AI MAX host.

## Original execution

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

## Files and verification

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

## Qualification and recovery scope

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
