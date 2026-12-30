# Reciprocal-scale root Make entry

The complete original-C qualification is published at
[`63841bb4`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/63841bb4da5f7f63b244910ee976c72bc5e881ee).
This batch exposes the same source, corpus, original-C reference, native build,
execution and audited saved replay through the root Makefile and the standalone
`tools/linux_scalar_native_v2.mk` fragment.

## Actual entry qualification

Four actual Make dry runs check both qualification and replay from the root and
fragment. Argument arrays preserve paths containing spaces and retain all source,
model, original-C provenance, build, native and replay stages.

An actual root `make replay-linux-reciprocal-scale-v2` then replays the complete
original 8,105 HIA and 8,105 original-C observations. It exits zero in
13.0169658349987 seconds. Its execution audit records exactly eighteen permitted
static decoder subprocesses, zero rejected attempts, zero target calls, zero
subject compilations, zero library loads and zero guests. The original native
report and all 113 qualified source inputs remain byte-identical.

`check-entry.py` retains the original entry checks. `entry-review.json` binds the
original tested root Makefile, scalar fragment, documentation, README, coverage
ledger and checker. `tested-Makefile.txt` preserves those exact tested Make bytes.
The complete command, process result, stdout, stderr, saved replay report and
execution audit are included alongside them. `source-review.json` records the
original scope check after the actual replay.

## Reconciliation with concurrent main changes

Before publication, main advanced from the component commit through `f5d02e34`
to `5130d624`. The first commit changes separate retained evidence. The second
adds one unrelated Make include and its associated files. These existing main
changes are preserved. The published Makefile therefore differs from the original
tested Makefile by that one inherited include; its only change relative to the
new parent is still the scalar include.

After restoring the unpublished files from the generation-three checkpoint,
`reconcile-entry.py` ran all four scalar dry-run routes in generation four.
`reconciliation.json` binds both Make identities and records exact equality of
every command and argument with the original routes, including paths containing
spaces. It also checks all 113 qualified source inputs before and after those
dry runs. The original native campaign and saved semantic replay were not rerun,
and their historical reports were not rewritten. This reconciliation runs zero
target calls, subject compilers, static decoders or guests.

## Coverage and current default

The README now lists seventeen completed component batches. The ledger adds one
precise checkpoint and appends the preserved HIA source and qualification receipt
to `include/linux`, where the original `reciprocal_scale` definition resides.
It retains `IN_PROGRESS`; the separate `lib` family is unchanged. All existing
gates, syscall rows, inventory identities and whole-Linux completion flags retain
their earlier values.

The root Makefile gains only the scalar include. It preserves the twelve-component
bitmap fragment, atomic host-artifact publication, both recent wait4 entries and
the existing `all: production-kernel` runtime102 selection. This entry performs
component qualification; default-runtime adoption remains separately gated.
