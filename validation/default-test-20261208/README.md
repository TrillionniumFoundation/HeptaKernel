# Default test gate, 2026-12-08

The repository's complete default `make -j2 test` dependency graph completed
with exit status 0 in a clean isolated checkout. The exact local source commit,
tree, command, compiler/runtime paths and script inventory are in `summary.json`.
The log contains 170 test-script invocations and 109 distinct Python test
scripts. These are invocation counts, not a claim that each script contains
only one test or that every separately named optional target ran.

`make-test.log.xz` preserves the complete 951,633-byte original log. Its raw
SHA-256 is `9f19efe89585d3e4f043c808180107db36f480872c54f14b8ed9d497ddd8e8fd`.
`build-report.json.gz` preserves the final repository-generated build receipt,
including source and object identities and actual PC/Q35 observations.

The source checkpoint includes the sealed-object helper and the first linked
I/O guest harness. Later Linux-number entry work has its own separate host and
guest qualifications. The default gate is local execution evidence, not a
remote Actions result. The log explicitly retains `FULL_LINUX_REWRITE: HOLD`.
