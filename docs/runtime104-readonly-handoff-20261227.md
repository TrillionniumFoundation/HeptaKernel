# Runtime104 read-only handoff

## Published and accepted

Commit `09d63d3d4b2ec8afeb42a19384d27d7e09030d92` contains 21 changed files.
The GitHub commit file list was independently read during this audit. Its
13 producer/verifier sources match the frozen r7 source manifest byte for
byte; the two supporting documents also match their recorded identities.
The machine-readable `validation/native-disk-init-exit-deactivate-v1-20261227/readonly-handoff.json`
lists all 21 paths, byte sizes and full SHA-256 values. The root publication
receipt records main reread and the commit/tree relationship. That receipt
and this handoff are later audit artifacts, not additional files in the
original 21-file commit.

The original r7 campaign remains accepted: four production-process guests,
204 callback completions, 202 ordinary returns, two terminal publications
and two deactivations; two separate privileged-control guests, 22 calls and
20 refusals; and two independent fresh-process saved-report replays. Durable
job `1a2b7362bac-d253-3d337` is succeeded/0 with complete durable output.

Original report identities are:

| Report under `/home/qq/hka51f-exit-deactivate-v1-r7` | Bytes | SHA-256 |
| --- | ---: | --- |
| `campaign.json` | 6,513 | `e2bda80c230dd59bbe676f893dc3097d79512b229d22dd57369f06c3ce524786` |
| `build-r1/report.json` | 2,187,439 | `851d69b6b0c4286b9671fc56223fb2d9067a02034163654b1002b0209a4e5216` |
| `guest-r1/report.json` | 3,842,667 | `45e03b252f289ee4866725bbe0af5c17d931305e55b3394739f8d097e2b81d65` |
| `controls-r1/report.json` | 848,597 | `d2d02b1b63cd1230ac3dd8bb1b80c0d3b07e813eefdecf71c093b6393126c829` |

The 2,535,796-byte production image is
`e0f61727533d7cfdabda87c1662dbc18afd05742da2457992206e0b1c8c6faaf`.
The published source manifest is 3,552 bytes,
`fe8b0185bf3a61e3d1884b07880d414bb2794e4f46c4ea8a353a4f10b5b69f80`.

## Existing unpublished records

| Existing durable job | Observed final state | Meaning |
| --- | --- | --- |
| `1a2b7590a1d-d253-3d6d2` | failed / 1 | First PC child-image attempt retained; strict exception-header reader refused. |
| `1a2b75d6f3d-d253-3d762` | succeeded / 0 | Two actual child-image guests and in-process checks recorded. |
| `1a2b76151af-d253-3d7a9` | failed / 1 | Independent child-image saved-report replay refused `Trace filter differs`. |
| `1a2b7637499-d253-3d7e6` | failed / 1 | Semantic-control preparation stopped at the same saved-reader refusal. |
| `1a2b7620d80-d253-3d7c5` | failed / 1 | Latest portable-closure discovery failed. |

All these final status records report complete durable output. The child
image's two real guest executions are not a qualified publication: fresh
replay failed, and none of the planned 24 semantic refusals completed.
They contribute no additional r7, default-runtime, or full-Linux credit.
The retained child report at
`/home/qq/hka51f-exit-deactivate-cpl3-fetch-v1-r2/guest-r1/report.json`
is 2,740,669 bytes, SHA-256
`6b4e195fb76afe528db2124c3e869b6aa2630c739692cf15160750f7bc359b87`.
Its `fresh-replay.stderr` is 1,603 bytes, SHA-256
`802e2e53f463bc29f30a959c3750b810369e0ea8be892edc4841e3f940235012`.

The original child r1 exception-format failure is retained under
`/home/qq/hka51f-exit-deactivate-cpl3-fetch-v1-r1`, including its guest log
and memory dumps. The independent-control refusal is retained by durable
job `1a2b7637499-d253-3d7e6` and its source under
`/home/qq/hka51f-exit-deactivate-cpl3-fetch-controls-r1`.

The earlier r3/r4 integrated-build failures remain in
`/home/qq/hka51f-exit-deactivate-v1-r3/build-probe1` and
`/home/qq/hka51f-exit-deactivate-v1-r4/build-probe1`. They record the extra
BSS-section binding refusal and the ELF32 absolute-symbol width refusal.
The r5/r6 earlier actual guest campaigns and their older readers remain
under their original roots. The r2 source-staging failure has durable job
`1a2b715ab1e-d253-3cf08`; it is not native execution evidence.

## Archive status

There is no completed runtime104 portable evidence archive to deliver.
The last observed directory,
`/home/qq/hka51f-exit-deactivate-v1-pack-r8/closure-r7`, contains discovery
stdout/stderr and a partial closure with a manifest and replay adapter. It
does not contain an accepted compressed archive. Its discovery log ends in
an SSL class-import type error in the adapter. Earlier pack attempts retain
their own dependency-discovery failures. Partial closure copies have not
passed a strict portable replay and must not be described as such.

No compressed archive SHA or compressed size exists for an accepted result;
no large archive was transferred to the local tmpfs. The published
`portable_archive_status=PENDING` remains accurate. The already published
v8 archive is a separate campaign and cannot stand in for runtime104.

## Stop boundary and outstanding scope

The root agent reported an automatic safety-review interruption with reason
`possible cybersecurity risk` and directed a read-only handoff. After that
instruction this lane started no guest, executed no native subject,
changed no privileged execution code, implemented no release owner, and
did not retry or replace the stopped dynamic lifecycle work. Existing job
statuses and files were only read; this handoff records their results.

Outstanding items are the unqualified child-image reader/control campaign,
the incomplete portable archive, and the unimplemented ownership handoff
or physical reclamation. The existing six-page claim contract retains all
six pages throughout the boot, including termination. Supervisor mappings
and numeric references remain in retained roots. Physical frees and claim
releases are **zero**. General process lifecycle, default-profile replacement
and full Linux acceptance remain **HOLD**.

The separately assigned ordinary user-mode VFS metadata test audit is a
different task. It does not resume the stopped guest, exception, page-table
or physical-reclamation work.
