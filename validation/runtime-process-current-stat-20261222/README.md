# Runtime process cleanup and current102 metadata consumers

The final validation matrix contains 112 passing tests across six suites.
The two process suites were rerun after independent review exposed ordinary
exit 0/17 leaders leaving same-session descendants. Their final 18 and 23
tests pass; the four unchanged Make/metadata/pio/fstat suites retain their
completed results. The original 106-test run and full logs remain recorded
as initial validation, not additional current test coverage.

Cleanup now applies to normal completion, failure, timeout and tested Python
interruptions, while preserving leader exit codes and existing report shapes.
No claim is made for untested SIGTERM cancellation or cross-session descendants.

The metadata consumer tests assemble all four original user programs and use
the independent full-memory models. This matrix executes real host process
fixtures but no HIA kernel workload or guest. Native contiguous PMM results
are recorded separately. Full Linux acceptance remains HOLD.
