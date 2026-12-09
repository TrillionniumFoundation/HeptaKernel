# Actual-exec open-description query evidence

The final r2 campaign qualifies the unchanged native HIA `F_DUPFD_QUERY`
provider through the default router after actual file-backed exec on PC and
Q35. Its two positive guests each execute 73 raw captures, 66 unified routes
and fourteen post-exec identity queries. A separately compiled provider that
confuses inode identity with open-description identity returns normally and
is detected by the actual user ELF on both boards. The identical 3,443-byte
ELF also executes successfully on host Linux 6.18.64. Full Linux acceptance
remains **HOLD**.

The [component contract](../../docs/native-vfs-dupfd-query-guest.md) explains
the checked states, query cases, control outcome and retained limits. The
dated suffix is UTC; the user-facing session date was December 8 in
America/New_York.

| Artifact | Contents |
| --- | --- |
| `summary.json` | Compact final results, exact input map, hashes and scope |
| `final-report.json.gz` | Byte-exact compressed final r2 report |
| `complete-evidence-manifest.json.gz` | Every archived file's original path, bytes, SHA-256 and permission mode |
| `complete-evidence.tar.xz` | Complete attempts, private workspaces, outputs and pristine source inputs |
| `verify-evidence.py` | Safe archive member and original-file verifier |
| `archive-verification.json` | Actual successful complete archive/original readback result |

The archive preserves these namespaces:

- `campaigns/r1/`: the complete first campaign, including both positive
  guests, Linux reference and the original FAIL report. The subsequent
  incorrect-provider build was not reached because of a harness API error.
- `campaigns/r2/`: the complete final PASS campaign, including all four
  QEMU runs, raw captures/stages/traces, process commands, logs, source and
  object identities, unchanged production providers, separately compiled
  control, complete model bytes and Linux reference.
- `pristine/r1/` and `pristine/r2/`: each campaign's exact pristine frozen
  input map. Modified test fixtures are recovered from the retained original
  derivation bytes and checked against their pre-derivation hash.
- `preflight/derived-fixture/` and `preflight/query-program/`: the original
  copied fixture inspection and isolated ELF/model/Linux smoke artifacts.
  These do not add independent native or QEMU qualification credit.

Original file bytes and permission modes are preserved. Only archive owner
and time metadata are normalized. Every archive member and its original
file was independently reread after compression. Packaging does not add
native or VM executions. The top-level terminal stdout remains in the
conversation; it was not reconstructed as an original log. Each QEMU process's
actual command, stdout, stderr, trace, frames and stages is archived.

Both attempts compiled the identical production native object set and used
the identical user ELF. The only r2 repair corrects the test harness's call
to its existing bytes-based mutation helper. Earlier positive observations
are retained but are not added to the final coverage counts.

Verify without extracting or executing target code:

```sh
python3 validation/native-vfs-dupfd-query-guest-20261209/verify-evidence.py
```

For source recovery, extract into a new directory using the verifier's
`--extract /path/to/new-directory` option. Copy `campaigns/r2/workspace/arch`,
`src`, `tests`, `tools` and `compatibility` into a new source directory, then
overlay `pristine/r2/` at that directory's root. The overlay restores fixture
sources before their derivation. Supply separately qualified compiler and
QEMU paths and select a fresh output directory. Absolute original paths in
the receipts are historical execution locations; they are not prerequisites
for archive-only verification.
