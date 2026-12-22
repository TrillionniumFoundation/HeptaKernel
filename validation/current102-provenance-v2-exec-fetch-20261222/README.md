# current102 provenance-v2 exec-fetch cohort refresh

The published exec-fetch predecessor reader changed its complete source bytes.
This refresh advances the experimental checker's one affected pin, regenerates
that derived unit and its source contract, and updates the exact reader counts
in the existing tests. The other 32 direct pins, 27 derived units, runtime,
spool and derivation algorithm are unchanged.

The original cohort passed all 32 tests before migration. The refreshed cohort
passed all 32 retained tests and the 22 existing exec-prepare/exec-fetch receipt
tests. Independent review reconstructed all 28 complete inverse source files,
retained 57 selected functions, 785 assertions and 52 continuation boundaries,
and checked complete logs and source inventories. The 68 old exec-fetch
assertions retain their function order; its published reader adds eight checks.

The complete frozen 1,818-member evidence archive is `raw-evidence.tar.xz`.
`post-freeze-main-check.tar.xz` retains the subsequent exact Git tree check of
239 original source paths against main 0956416 and the publication sealer.
Historical source-only reports and the earlier 6ffd cohort remain unchanged.

This is a source-only prototype maintenance result. It does not replace the
production image verifier or qualify a complete current102 image. There were
zero new HIA compiler calls, native provider calls or guest boots. None of the
default runtime's 554 source inputs changes in this commit.
