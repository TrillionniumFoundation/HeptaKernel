# Retirement with owner v2: preserved ordinary-data execution

Frozen source: `b9ba901bedd10af6bb16a160f890a91eb9500f7b`.

The full ordinary host completed 18,849 native calls and its internal journal
replay. An independent saved replay also passed. The original job remains
failed: its final separate replay encountered EDQUOT while the stack decoder
wrote a temporary text file. No original failure was rewritten or removed.

## Distinct execution identities

| Job | Terminal | Result |
| --- | --- | --- |
| `1a291771157-774e-ad48` | Failed / exit 1 | Prepare, fresh native, saved native verification, ordinary host and internal replay passed; final separate replay hit EDQUOT |
| `1a291a871ec-774e-b0cb` | Succeeded / exit 0 | Replayed all original 18,849 saved entries, with zero additional subject calls |
| `1a291b584ab-774e-b1b7` | Succeeded / exit 0 | Read-only preservation of selected complete reports, objects and terminals |

The raw `job-records/*/exit.json`, `exit.witness.json`, original requests and
logs preserve both execution identities. Complete/durable publication, launch
nonces, witness hashes, two-CPU quotas and nice level 5 were checked.

| Phase | Exit | Seconds | Original limit |
| --- | ---: | ---: | ---: |
| Prepare | 0 | 194.543253 | 600 |
| Fresh strict native | 0 | 64.016433 | 300 |
| Saved native verification | 0 | 16.153953 | 300 |
| Host and internal replay | 0 | 730.955082 | 1200 |
| Original separate replay | 1 | 18.646763 | 900 |
| Independent separate replay | 0 | 264.518974 | 900 |

The independent replay used the original program and `--replay-only` CLI,
with a private mode-0700 TMPDIR in the same checkout. Its write/fsync/read/remove
probe passed; all 246 source files and nine original evidence files remained
identical before and after. Its stdout exactly equals the original host stdout
and parses equal to the full original report. The private TMPDIR was empty at
finish. The actual user quota limit is unknown; no quota or mount was changed.

## Qualified behavior

Actual calls: check 10,135 / prepare 1,048 / validate 7,666, across all 25
original categories. The campaign recorded 18,529 lifetimes, 45,612 distinct
allocations, 46,412 root arguments and 800 reuses. Full live and dormant
payloads and guards were read back. Internal and independent replays each
covered 18,849 saved entries without creating additional native calls.

The fresh build retained 44 subject-object compilations, eight native gates,
seven final whole objects, 20 ABI records, seven relocations and all 14 exports.
All 14 complete export graphs pass the original 65,536-byte capacity and
`3 * (call_stack + 8) + 4096` rule: retirement check requires 63,568 bytes;
prepare and validate require 63,808. Local preservation verification remeasured
the complete shared library and matched every original export record.

## Preserved original material

`manifest.json` identifies all 58 selected complete original files by remote
path, bytes and SHA-256. They are present individually and in
`retirement-owner-v2-priority.tar.xz`: 148,764 bytes, SHA-256
`bf652b862f5ae4afa07314b81f46d086e9beb24a82c8e3458eee0a9c7f381c08`.
All 59 archive members, including its manifest, were verified on the producer
and again after the full archive was downloaded.

The complete native, host and prepared reports are in
`original-r1/{native,host,prepared}/report.json`. All phase commands and
stdout/stderr, original failure, 246-path source closure, independent replay
summary, seven objects and full shared library are included.
`review/` contains the local all-export graph and evidence verification.
`provenance/` preserves drivers, source checks, storage diagnosis, original
tool readbacks and launch-unknown/fence history. A future-launch fence does not
establish historical non-execution.

The first local review helper incorrectly compared the entire host library
descriptor to a three-field identity. Its source and failed receipt remain
in provenance. The corrected helper compares `library.subject_library` and
also requires the full 14-export/7-object binding, seals and unchanged code.
No original report, object or execution was changed.

## Remote custody and scope

Five original journal/inventory payloads total **298,544,194 bytes**. Their
exact paths, sizes and hashes are in
`manifest.json:original_journals_retained_remotely`.
**Those payloads are not downloaded or included here.** Original source
snapshot copies and remaining native work directories also remain remote.
The full replay ran there; local review authenticates the complete preserved
reports and terminal evidence, without claiming a local journal replay.

This execution qualifies B9. The later CI definition
`bc49ead385c00d7f05b2b51873d0706b2159be74` has source/syntax checks only:
the new workflow has not executed and receives no native/guest credit here.
Later combined sources need their own source closure and qualification.

Ordinary controlled-data behavior and standalone stacks are qualified.
Physical RAM ownership, live workspace leases, hardware alias retirement,
current-task authority, physical zeroing, guest boots, resident fit and the
four full-runtime stack proofs are not established. Runtime qualification is
false and full Linux acceptance remains HOLD. Old provider source and old
70,336/70,576-byte failures remain preserved in prior evidence.

To check the preserved material against an exact B9 source closure, choose a
fresh output directory:

```sh
python3 -B validation/retirement-owner-v2-behavior-20261219/verify_evidence.py \
  --repository . \
  --evidence validation/retirement-owner-v2-behavior-20261219 \
  --output build/retirement-owner-v2-evidence-independent-review
```

This verifies source identities, preserved bytes, both terminals, report
relationships and all 14 stacks; it makes no subject calls or local claim
to have replayed the remote journal payloads.
