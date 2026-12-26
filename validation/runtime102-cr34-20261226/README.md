# Runtime102 CR3 refusal4: actual execution and retained failures

The two exact offline argument variants each passed their original observer on
`pc` and `q35`: stale expected root returned native status 9 twice; invalid
physical width returned status 6 twice. All four native CR3 calls refused;
no CR3 change or activation of the stale root occurred. There were zero
syscalls, zero device-initialization calls and zero snapshot-provider calls.
Complete readonly backing disks and both derived ELF files were checked.

The authoritative `ai395` job `1a2b48cfeb0-d253-35a49` exited zero after
315.15974314999767 seconds, using frozen source commit
`cd57ef72f268b0319f4320ae24e809f6dbce03b5`. Producer replay passed, followed by
a separate fresh-process replay in job `1a2b493c3a2-d253-35bd7`. Both replay
receipts add zero guest, native-host and compiler executions. Exact launches,
complete small logs, four case identities, native statuses, complete-file
derivation records and source bindings are in `execution-evidence.json`.

## Original retained evidence

The complete aggregate remains on `ai395` at
`/home/qq/hk6bd/cr34-r4/report.json`: 4,251,967 bytes, SHA-256
`1a5b40e750a5993711fbaf95d303ee5fd879460c7367327a3cd59c701e49dcd7`.
Its corpus retains 1,252 artifacts and 615 source identities. The compact
37,160-byte evidence was transferred byte-exactly, SHA-256
`7c7bc82c776a1cda2df4de70c3f5ca067ca6a1a7c687b3afd87f486026203fda`.
A report-only gzip remains at `/home/qq/hk6bd/logs/cr34-r4/report.json.gz`:
388,948 bytes, SHA-256
`06e55aca4471eab5a4616e0811c281d8fbfc4fd8c16412620ca9dc68722f35b1`.
The gzip does not contain the separate case artifacts.

## Retained unsuccessful attempts

The first attempt stopped on the `/tmp` tmpfs user quota. Its first `pc` case
passed; the following `q35` case retained an incomplete physical dump. The
partial aggregate is `FAIL`; all 934 original files remain unchanged and
receive no successful-campaign credit. The filesystem still had free blocks,
but its mounted `usrquota` caused writes to fail. New output and temporary
directories were placed on the account's ext4 filesystem with available space.
No original evidence or other task's files were removed.

A later launch returned an unknown outcome. Its original identity was fenced
against future execution; both systemd scopes subsequently reported no unit,
and its exclusive output root was absent. Historical execution remains marked
unknown. A separate checkout preparation then failed while cloning a partial
promisor repository, before reaching a guest command. The successful attempt
used a fresh direct fetch into its own ext4 checkout. `failed-attempts.json`
retains these exact identities, states, errors, resource observations and the
complete original failure-manifest receipt.

## Scope

This closes the four-case CR3 refusal adapter. Only the declared argument bytes
change; all other ELF bytes, symbols, physical graph and complete 102-object
native image binding remain checked. There were zero HIA compilations or boot
assemblies and four ordinary user-program assemblies. Normal caller acceptance,
the complete 83-target matrix, general recovery, frame reclamation, scheduler,
SMP and default promotion remain unqualified; whole-Linux acceptance is `HOLD`.
