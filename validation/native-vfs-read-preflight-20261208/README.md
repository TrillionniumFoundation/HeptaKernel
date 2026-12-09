# Native VFS read admission: retained host evidence

The first complete `read-preflight-r1` campaign is **PASS** for a standalone
native read-admission component. It accepts request136 and state9024, returns
a full64 count or errno and preserves both inputs. No user copy or owner
publication is performed. **Guest executions: 0. Full Linux acceptance: HOLD.**

The campaign retains 1858 complete request/state/canary comparisons, including
1083 cases also compared against the unchanged native sequential owner;
27 protected-memory calls; 960 actual Linux regular-file read comparisons;
and 12 normally returning compiled incorrect controls, all detected. The
Linux calls additionally check their actual cursor and complete destination.
Counts describe separate evidence categories and are not added together as
implemented syscall coverage.

All 17 read-only helper bodies remain byte-bound to the sequential owner.
The request context suffix is ignored; the execution pin is validated without
modification. The native borrowed-view compiler, repeated empty-PATH output,
sealed prelink/link inputs and complete object/loaded-text bindings are
recorded in the unmodified report. No campaign was rerun during packaging.

## Retained files

- `complete-evidence.tar.xz` contains every original file under the first run
  directory, including native objects, build streams, controls, Linux
  observations and all 54 frozen inputs.
- `complete-evidence-manifest.json.gz` records every member's name, source
  path, size, mode and SHA-256.
- `final-report.json.gz` contains the exact original report bytes.
- `summary.json` records the execution command, bounded results and identities.
- `archive-verification.json` records the full member readback, frozen-input
  validation and unchanged originals.
- `verify-evidence.py` verifies the archive and final-report identity without
  extracting or executing archived code.

The archive contains **262 regular members**, totaling **13,031,486
uncompressed bytes**. Its compressed size is **226,448 bytes**, and its
SHA-256 is `e94a7ebfd07847f584fb5acf985f49e15f1fff24d2ce5e6c2183b4b21055675e`.

Run `python3 verify-evidence.py` in this directory to verify the retained
bytes. This checks archival integrity; it does not rerun native or Linux
qualification. See the [component contract](../../docs/native-vfs-read-preflight.md)
for admission order, read-specific generation policy and explicit limitations.
