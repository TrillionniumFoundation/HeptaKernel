# Actual supplied-interval build245 evidence

The actual four-object build and the saved native-report verification both
completed successfully. The root launch returned session 26999;
its terminal return `bdf8b2` has exit code 0 and status
`BUILD_AND_ORIGINAL_NATIVE_REPORT_VERIFIED`. The controller reported
7.096396481996635 seconds for this build-and-verification attempt.

| Actual observation | Result |
|---|---:|
| Component source pairs completed | 4 |
| Component compiler invocations completed | 8 |
| Objects | 4 |
| ABI records | 14 |
| Exports / complete analyzed export stack graphs | 9 / 9 |
| External rel32 relocations | 9 |
| Metadata | 4,608 bytes |
| Source inputs / tool-source locks | 87 / 27 |
| Maximum standalone stack requirement / unchanged capacity | 56,464 / 65,536 bytes |
| Subject / direct-provider / host entry calls | 0 / 0 / 0 |

The maximum is `native_task_accounting_supplied_interval_advance`:
17,448 export-stack bytes, plus one 8-byte call return, with the existing
3-times capacity rule and 4,096-byte reserve. This is standalone stack
qualification. Actual syscall/IRQ stack use and divide-exception freedom
remain unproved. The total compiler-invocation count is unknown: the eight
completed component invocations do not count the prelink tool compilation.

## Published original observations

- `launch-tool-original.json` and `terminal-tool-original.json` are complete
  tool return objects, serialized as JSON without truncation.
- `actual-read-tool-original.json` is the complete return from the successful
  passive read of the actual controller/native reports.
- `actual-report-projection.json` preserves that read's exact stdout bytes.
  It contains report identities, actual counts, both phase records, every
  measured export stack record, DSO identity and observed retention keys.
- `evidence-status.json` records which complete originals are still pending.
- `buffered-consistency-review.json` records the publication-time consistency
  checks. These checks execute no project or native code.

The projection is a selected view of the reports. It is not the complete
15,191-byte controller report or the complete 308,182-byte native report.
Their observed SHA256 identities are respectively
`c50c7db161d111846c90f447793835e31e6dbe7483de3cf40077fadcb81d60cf` and
`164bf6c623484d63cc37a796a519f5b147d4eaccbc6d878e5fe618a7b45c4ab3`.

The unchanged controller created after-build and after-verify retention
archives before the execution service went offline. This publication has
the already-returned observations; it does not contain the complete original
reports, archives, DSO or source preparation archive. The archive member
counts and identities have not been independently read after this build.
Full-byte recovery and independent archive review remain pending access.
No reconstructed report or new build is presented as an original.

## Remaining integration work

Model attempt03 previously passed 191 cases with an independent full-byte
saved-data review; see [its evidence](../task-accounting-supplied-interval-model03-280/README.md).
No component entry was called by this build. The 929-case owned-group native
campaign and the 163-case supplied-interval ordinary-data campaign remain
unexecuted. The latter has a checked data selection, not a completed runner.

A real nanosecond clock producer, trusted task/lifetime identity, explicit
scheduler/accounting commitment, mixed non-CPU producer protocol and
lifecycle integration remain open. Full Linux acceptance is **HOLD** and
`full_rewrite_complete` remains false.

The source and fixed capacity policy are unchanged by this publication.
The document status banner is updated; the older source/model text remains
a clearly labeled historical snapshot.
