# Native VFS write preflight: complete host evidence

The final **write-preflight-r4** campaign is **PASS** for a standalone read-only admission component. It accepts request136 and state9024, returns a full64 admitted byte count or errno, and preserves both inputs. It neither copies user data nor publishes VFS state. **Guest executions: 0. Linux comparison calls: 0. Full Linux acceptance: HOLD.**

Final-run evidence contains **1,474** complete request/state/canary comparisons, including **699** comparisons against the retained native sequential owner; **26** memory-guard cases; and **10** normally returning negative controls, all **DETECTED**. These are separate categories. Counts are not summed across repeated runs or presented as completed Linux features.

All 17 read-only helper bodies remain source-bound to the qualified sequential owner. The request context suffix at bytes128–135 is ignored; the execution-pin suffix at state bytes8992–9023 is read for validation and remains immutable. The locked link-views compiler, native prelink gate, repeated empty-PATH compilations, source/object/loaded-text bindings, and controls are retained in the original reports.

## Preserved attempts

| Run | Original status | Recorded outcome |
|---|---|---|
| r1 | FAIL | Compiler-profile refusal; original exception and log retained. |
| r2 | FAIL | Loaded-text symbol-offset harness assertion; original exception and log retained. |
| r3 | PASS | Completed host campaign before explicit gate/Make input freezing. |
| r4 | PASS | Final completed host campaign, including the gate source and Make fragment among 54 frozen inputs. |

## Files

- `complete-evidence.tar.xz`: every file in all four run directories and their four external logs, without rewriting any report.
- `complete-evidence-manifest.json.gz`: exact archive member paths, sizes, SHA-256 hashes, original paths, and modes.
- `final-report.json.gz`: byte-exact compressed final r4 report.
- `summary.json`: bounded scope, final counts, named control outcomes, and per-run original statuses.
- `archive-verification.json`: full member readback, fresh extraction, frozen-input checks, and unchanged-original verification.
- `verify-evidence.py`: verifies the retained compressed archive and every regular member; it does not execute any archived implementation or test.

The archive has **573 regular members**, totaling **24,193,118 uncompressed bytes**. Compressed size: **500,768 bytes**. SHA-256: `a77112ec073b560bb2844f193bf90098dc6bdc1a68ff935ef07e805a908800d1`.

Run `python3 verify-evidence.py` from this directory for archive verification. No campaign was rerun while packaging.
