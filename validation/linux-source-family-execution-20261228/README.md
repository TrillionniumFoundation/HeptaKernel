# Executed Linux source-family accounting

The existing 16-test suite and the actual accounting command both pass. The
fixed Linux commit is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and the
reconstructed root is `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

| Checked property | Result |
| --- | ---: |
| Complete tracked leaves assigned once | 96,081 |
| Reconstructed directory tree positions, including root | 6,285 |
| Source-family selections | 659 |
| Recursive subtree selections | 635 |
| Direct-leaf buckets | 24 |
| Original family selections retained | 347 |
| Added selections retained | 312 |
| Executed suite tests | 16 |
| Frozen input files unchanged in bytes and modes | 12 |
| New coverage insertions | 0 |

The accounting output is byte-identical to the existing
`compatibility/coverage.json`; the derived family data is byte-identical to
`compatibility/linux-source-families.json`. The tests retain wide integer
bytes, reject missing or changed tree/family identities and boolean counts,
and check the coupled closure identity function. The project's full closure
command and its unrelated target tests are outside this execution.

The first attempt stopped before running either project command because
three retained inventory inputs were absent from the working checkout. Their
exact existing Git blobs were materialized into absent paths after matching
the published main commit `7c11b7e461236e81b25866704d2dd6b8596cb33f`,
Git blob IDs and fixed SHA-256 values. Existing files were not overwritten.
The second attempt completed all tests and accounting. Both attempts and the
materialization records are preserved independently.

The complete archive contains **60 regular members**, representing **8,213,393
uncompressed payload bytes**. It includes every input, both attempts, original
Git-materialized inventory bytes, complete generated outputs, controllers and
all nine selected durable job files for each of the three original jobs.
Every archived member was read back and compared by bytes, mode and SHA-256.

| Durable job | Outcome |
| --- | --- |
| `1a2bc4bb855-49c7-7433` | Initial missing-input failure, preserved |
| `1a2bc4cd942-49c7-7473` | Exact Git-blob materialization, succeeded |
| `1a2bc4dae0f-49c7-74ac` | All 16 tests and accounting, succeeded |
| `1a2bc4f9121-49c7-750a` | Complete archive readback, succeeded |

Join `linux-family-evidence.part-000` through `part-003` in numeric order.
The resulting `tar.xz` has **2,952,212 bytes**, SHA-256
`16066a4d6c42c6d2c6afc3e42f43596bb36ff8b00d209995d4e05e10932f8824`.
The compressed manifest records every member and the index records each part.
`qualification.json` and `archive-job.json` expose the successful result and
archive supervisor outcome without requiring extraction.

This execution qualifies the tracked-path partition and its controls. It
adds zero HIA compiler invocations, native subject calls or guests. Existing
full-scope status remains: 17 gates (13 in progress, four not implemented),
422 syscall rows (41 in progress, 381 not implemented), and 659 source-family
rows (four in progress, 655 not implemented). No status is promoted;
`inventory_complete=false`, `full_rewrite_complete=false` and full Linux
acceptance remains `HOLD`.
