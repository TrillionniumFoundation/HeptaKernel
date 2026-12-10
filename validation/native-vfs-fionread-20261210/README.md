# Native FIONREAD evidence

The standalone native HIA provider passes 2,799 independent complete-state/user
comparisons, 1,332 actual Linux raw ioctl comparisons, 72 protected-memory calls
and ten compiled incorrect-source controls. This campaign contains no guest
executions and does not close the general ioctl row or full Linux acceptance.

`complete-evidence.tar.xz` retains all 61 files from the test run, including
input sources, compiler/tool identities, production and control objects and
shared libraries, raw guard outputs, the complete report, actual invocation
record, and the initially rejected source. The archive was round-trip verified
against `complete-evidence-manifest.json.gz`. `summary.json` contains the archive
and report hashes and actual result counts; `report.json.gz` is a convenient
copy of the complete report inside the archive.

See `docs/native-vfs-fionread-syscalls.md` for the contract and reproduction.
