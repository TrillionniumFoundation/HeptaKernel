# Captured bitmap remap Make entry — 2026-12-30

The complete remap qualification from commit
`0b7992a885624668d67a0897640fc1effc607e0a` is available through the root Makefile
and `tools/linux_bitmap_native_v2.mk`. Eight components have complete qualification
and saved-replay targets. The root default remains the 102-object production entry.

## Actual verification

Four actual Make dry runs check root and standalone qualification/replay routes,
including arguments containing spaces. All six qualification phases are retained.
The actual root-Make saved replay completed in 23.791 seconds, exit 0,
with empty stderr. It rechecked **9,080 HIA and 6,122 original void C observations**.
Exactly 24 permitted static decoders ran, with zero new target calls, library loads,
compilers or guests. The original native report remains byte-identical.

Original report: `/home/agent/heptakernel-0095-remap-native-r2/report.json`.
Actual replay: `/home/agent/heptakernel-0095-remap-make-r1/replay/bitmap-remap-v1`.
The command, process result, stdout, empty stderr, complete replay report,
execution audit and four route checks are retained here. This check uses the
original paths; fresh-location restoration requires separate evidence.

## Coverage

Checkpoint 278 records the completed component and exact evidence hashes.
All previous 277 checkpoints and all other coverage fields remain unchanged:
17 gates, 25 source-family groups and 422 syscall rows. The inventory and full
rewrite flags remain false, and whole-Linux acceptance remains **HOLD**.

Only the shared bitmap fragment, its guide, README and additive checkpoint change
outside this evidence directory. The root Makefile is unchanged, as are all 137
frozen qualification inputs. The published component retains the initial failed
nine-word compiler attempt separately from the successful six-word qualification.
