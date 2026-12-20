# Runtime98: original full30 qualification terminal checkpoint

The original runtime98 acceptance run completed successfully at source commit
`51d3e6c1af9ddb7fe661ceaad7369a0c6e9a059b`, tree
`6ee5c461c218870d9c00348653dc9154baa08762`. The durable process terminal
reports `succeeded`, exit 0, complete durable output, and confirmed terminal
publication. All four original acceptance steps exited 0. The final original
qualification reports **98 linked native objects, 26 assembly call sites,
30 campaigns, and 42 actual guest boots**. The prior 27-campaign aggregation
and complete guest image verification also succeeded.

This is the original workflow's four acceptance steps using the previously
qualified twelve compiler producers and pinned QEMU. It is not a claim that
all workflow setup steps were rerun in GitHub Actions, or that the separate
82-target runtime matrix completed. Full Linux acceptance remains **HOLD**.

## Exact original outputs

`original-terminal.json`, `outer.stdout`, `outer.stderr`,
`original-four-steps.json`, and `final-stage.stdout` retain the terminal,
complete outer logs, step results, and final verifier/aggregation output.
`qualification-receipts.json` extracts the three identities from the unchanged
final-stage output. The full30 report is 52,680,527 bytes with SHA-256
`79defdfb26d394c51511b3799573d75a602fc7be72925f483ff60fe22fd336ad`.
The original job is `1a290e9e40c-774e-a585`.

An independent readback job, `1a291868222-774e-ae7a`, also reached a durable
`succeeded`/exit-0 terminal. The included `readback-utility.py` read the complete
original full30, prior27, runtime and thirty campaign reports; authenticated
the embedded receipts against the original files; checked 552 source files
against the exact Git blobs; and checked all four original command arrays.
It then created an archive containing 602 original files and reread the
original files to ensure that their complete bytes had not changed. The
readback performed **zero compiler invocations, native subject calls, and
guest boots**. It did not rerun individual raw trace replay.

## Transfer boundary at this checkpoint

The remote archive `original-full30.tar.gz` is 16,840,736 bytes, SHA-256
`a8f1cc605a249f84b424cf12606b764ce40f66a0596a3079a98e4bf73179bd51`.
The remote archive, 161,820-byte manifest and 193,206-byte readback report are
identified in `artifact-readback-summary.json`. **Their complete bytes have
not yet been transferred and independently verified locally at this
checkpoint.** They remain in the original remote output directory. This
small publication preserves the actual successful terminal and exact output
identities while the lossless full archive transfer is pending. No archive
member-level verification is inferred from this checkpoint verifier.

The preserved reference driver has SHA-256
`f83a65b2354194b45d7f7b0b8bee350d28454ca3bf48ab21ca9de16208430691`.
The original external driver path was not retained locally; the controller
metadata inventory refused its entry bound. The readback authenticated this
reference against all four complete original `command.json` arrays. It does
**not** claim that the reference file is the original external driver.

## Recheck the published checkpoint

Run `python3 -I -S -B verify_checkpoint.py` from this directory. The verifier
checks every included file's complete identity, both authoritative terminal
records, complete local stdout/step consistency, the exact qualification
receipts, and the readback launch/upload identities. It executes no project,
compiler, native subject or guest code. The full archive has a separate,
still-pending verification boundary. All earlier failed attempts remain
preserved in their original output directories.
