# Syscall inventory source identity repair

The native x86-64/x32 source projector previously accepted a different valid
Git blob when the inventory rows, their reported hashes and the vendored copy
were changed consistently. It did not bind the selected blob to the syscall
table's path in the pinned tree. The IA32 projector already checked that path's
OID, but both projectors followed local Git replacement refs and trusted the
bytes returned by object lookup without recomputing their Git object hash.
Both also accepted a forged executable mode for the selected table, and the
native projector accepted a forged entry type.

The shared `tools/linux_git_source.py` helper now reads the exact leaf from
the pinned commit using `git --no-replace-objects`, checks path, mode, type,
OID and size against the supplied record, and hashes the original blob bytes
with Git's object header. Both projectors use it. The adjacent helper loading
supports the existing isolated `python3 -I` workflow commands.

## Executed regression

`tests/test_linux_syscall_source_binding.py` uses actual isolated Git
repositories, valid unrelated blob objects, local replacement refs and an
intentionally corrupted loose object. It does not mock the Git commands or
claim to execute a Linux kernel. The normal source test deliberately poisons
the working tree; the importer must still read the pinned bytes. A separate
normal case invokes the complete command-line program under Python `-I`.

The exact final 16-test file was run against both old projector sources from
commit `03be82fe344fb3f06d5398dc7f0b7ac572485c4d`: **8 failures and 2 errors**.
The failures demonstrate accepted false identities; the two errors show
original records being rejected merely because a replacement ref changes the
object lookup. The repaired projectors pass **all 16 tests**. The original
native/x32 projection suite passes **2 tests**, and the IA32 suite passes
**3 tests**. Complete original streams and command/input hashes are retained
beside this file in `receipt.json` and the four `.stderr` files.

`tests/test_closure.py` separately retains **27 candidate-binding controls**,
**12 rejected malformed manifests** and **1 held false-completion claim**.
The full-acceptance command continues to return **HOLD / exit 2**, with 17
gates, 347 source-family obligations and 422 syscall rows pending. Neither
completion flag nor any coverage status was changed.

This closes the demonstrated source-admission defects. It does not qualify
the contents of an arbitrary inventory report, all Linux source semantics,
syscall behavior, or full Linux implementation. Normal output schemas and
source-only status remain unchanged.
