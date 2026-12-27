# Callback complete v1: actual native evidence

`report.json` is the byte-exact final r3 report from ai395. The actual run
compiled the HIA source twice with the pinned compiler, linked and executed
the resulting native owner, and assembled its isolated kernel caller.

The run passed 274 native candidate calls: 35 normal completions, 163 terminal
publications, 24 opaque bridge errors and 52 selected-root refusals. All
complete 4 KiB after-pages matched the independent oracle. The 222 applicable
cases also matched 385 actual calls into the original native dispatch,
finish and exit-publication providers. These are host calls; this batch
records zero guest executions and does not qualify the complete kernel.

`callback-complete-v1-evidence-r3.zip` retains both compiler outputs, the
renamed object, linked native libraries, all 274 before/after page records,
the exact input source snapshots, original provider objects, assembler
output, command records and logs. Its `MANIFEST.json` binds every other
archive member by size and SHA-256. The archive also preserves the separate
first attempt that failed during assembly because the host's `/tmp` quota
was full. That failure is not included in the passing call counts.

`archive.json` records verification of all 66 manifested members, exact
matches between final input snapshots and the checkout, and a separate
offline recheck of all 274 recorded pages against the oracle. That recheck
does not count as new native execution.

Archive SHA-256:
`984a631d189e7d9edb7efa10cae55eb0fac1dafeace14b7779b74a0170ac7e29`.

See `docs/native-disk-init-callback-complete-v1.md` for the internal caller
contract, current single-BSP and exclusive-root premises, exact assembly
derivation, native reproduction commands and remaining linked-image
qualification work.
