# Callback103 baseline34 qualification

The unchanged 34 consumer cases passed on the actual callback103 image:
1,074 system calls and 1,068 completed returns, across 12 writable, 12
read-only, six process, and four timer guests. The original producer also
completed its saved-observation replay.

The later independent qualification ran the exact frozen original verifier,
checked three exact scope booleans and the captured QEMU launcher/binary pair,
and passed ten rejection controls. A separate fresh process replayed that
qualification, including another full original-reader replay. These later
checks add zero guest, native-call, or HIA-compiler execution credit.

## Files in this publication

- `report.json` is the compact summary, retaining the original execution and
  final qualification identities without rewriting either report.
- `qualification-report.json` is the exact 30,233-byte final report, SHA-256
  `2605394a3bc7acae2e038086da1438dc55d7de8ef63a8742a43e1628a340c06d`.
- `qualification.*` and `independent-replay.*` preserve the final wrapper
  commands, stdout, and stderr. Both commands returned zero; both stderr
  files are empty.
- `source-stage.json` binds the three revised source files used by the final
  qualification. The revised producer is not attributed to the earlier
  actual 34 executions.
- `original-execution-sources/` preserves the exact original driver and
  selection adapter used by those executions.
- `prior-qualification/` preserves the earlier passing qualification and its
  source. The final reader adds a before/after identity check on its own report.
- `failed-attempts/staging-r2.stderr` preserves the missing-stdin packaging
  failure. It occurred before source-directory creation or qualifier execution.
- `durable-process-receipts.json` retains authoritative terminal states for
  the actual 34-case campaign, both completed qualifications, and that failed
  packaging attempt.
- `publication-manifest.json` enumerates the exact source and evidence files
  in this batch, excluding itself from its own payload list.

## Retained raw evidence

The full original 34-case outputs remain at
`/home/qq/hka51f-callback-complete-baseline34-r1/guest-r1` on ai395.
The final qualification is at
`/home/qq/hka51f-callback-complete-baseline34-qualification-r3/qualification-r1`.
This publication contains the files enumerated above; it does not contain a
complete raw archive of the 34 guests. Portable replay and raw-archive
publication remain separate evidence-delivery work.

The image is still an explicit candidate. Full runtime-consumer coverage,
default-profile adoption, and full Linux acceptance remain on hold. See
`docs/native-disk-init-callback-complete-v1-baseline34.md` for source roles,
qualified tool identities, and the remaining scope boundaries.
