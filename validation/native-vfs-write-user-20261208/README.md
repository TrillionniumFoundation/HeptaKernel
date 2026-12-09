# Direct native user writes: complete host evidence

The final `native-vfs-write-user-host-r2` campaign is **PASS**. It qualifies
the two-object native direct-write composition with roots 224/4096/9024 and
full64 results. The actual user view is passed directly to the unchanged
sequential owner, without a full-page input or output staging copy.

Final evidence includes **2057** complete independent state comparisons,
of which **2018** also match a separately compiled original Core owner;
**160** persistent calls; **288** actual Linux regular-file write comparisons;
**56** protected-memory calls; **10** detected normally returning compiled
controls; and **one** distinct eager-read control caught by an expected
SIGSEGV in an isolated worker. Every successful Linux comparison checks the
result, actual cursor, full file bytes and unchanged source.

Four successful guards place a 4096-byte logical user view across two
physical pages with one page inaccessible. Only the bytes actually consumed
by the owner are accessed. Other guards make the entire user source
inaccessible for refusals/zero-length writes, or read-only for successful
writes. These checks do not supply recovery from faults in required bytes.

**Host-campaign guest executions: 0. Recoverable faults: not implemented.
Full Linux acceptance: HOLD.**

## Preserved attempts

| Directory | Original status | Outcome |
| --- | --- | --- |
| `native-vfs-write-user-build-r1` | FAIL | Initial direct-entry source refused by the compiler with exit 2. |
| `native-vfs-write-user-build-r2` | PASS | Distinct result-variable names; repeated native build and sealed link pass. |
| `native-vfs-write-user-host-r1` | FAIL | Production, guards and Linux comparisons pass; a proposed call-removing control is refused by the compiler. |
| `native-vfs-write-user-host-r2` | PASS | Control retains the call and suppresses its result; all production and negative checks complete. |

The two host runs have identical production source, object and loaded-text
hashes. Repeated production calls are not added together as new coverage.
All original failed outcomes remain failed in their archived reports.

## Archive and verification

- `complete-evidence.tar.xz` contains every original file under all four
  directories, including native sources, compiler streams, objects,
  independent observations, control artifacts and frozen inputs.
- `complete-evidence-manifest.json.gz` records every member's path, original
  path, size, mode and SHA-256.
- `final-report.json.gz` is the byte-exact final host report.
- `summary.json` retains the command, final counts and production identities.
- `archive-verification.json` records full member readback, input validation
  and original-file preservation.
- `verify-evidence.py` checks the archive without executing archived code.

There are **1694 regular members**, totaling **39,037,972 uncompressed bytes**.
The compressed archive is **2,078,568 bytes** with SHA-256
`1f5cb03ef5085a481088b3d0c7dbad529b7f0a1e61f60adac2c6a9f3d185b1e1`.
The final host campaign freezes **60 source inputs**. All archive member
hashes/modes, original bytes/modes/mtimes and final report identity were
checked after packaging. No campaign was rerun during packaging.

Run `python3 verify-evidence.py` here to verify the archive bytes. See the
[component contract](../../docs/native-vfs-write-user.md) for preserved error
order, precise protected-memory cases and scope limitations.
