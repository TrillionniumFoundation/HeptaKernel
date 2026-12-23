# ktime scalar integration: retained R1 and completed R2 source checks

R2 passed **35 shared-source controls and 14 original scalar source/model tests**.
It preserved 14,092 raw interpreter vectors. There were no new compilers,
decoders, gates, subject loads, native calls or guest executions in this cohort.

| Cohort | Preparation | Shared controls | Bounded scalar entry |
| --- | --- | --- | --- |
| R1 | PASS, 49 staged inputs | PASS, 35 tests | FAIL before the first test; absent stage bytecode probe was refused |
| R2 | PASS, 49 staged inputs | PASS, 35 tests | PASS, 14 tests, 22 declared/actual project reads, 14,092 vectors |

R2 changes only the bounded entry's private `sys.pycache_prefix` location and
its recorded metadata, plus the exact entry identity used by the shared tests.
The stage's undeclared-read guard, original scalar source/model/test files,
static admission helper and native candidate remain unchanged. The raw R1
failure remains present, including its authoritative nonzero exit.

## Complete archive

`raw-evidence.tar.xz`: 752436 bytes, SHA256
`1f5e3c4e19f469076f5495b578045815f90e25b9429aff3b512a0c804d3b02df`. It has 290 regular members, covering
289 original/source paths and 9420267 uncompressed member
bytes. Its first member is the complete `manifest.json`; every member's
contents and POSIX mode were independently reread against its original path.
No symlinks, hardlinks, sparse files or extra members are admitted.

The archive preserves both original cohort directories, the 36 preceding
source inputs, all 22 published scalar inputs, both six-file candidate sets,
the 49-file stages, private 22-file test stages, all raw vectors and reports,
source deltas, exact request documents and original MCP response texts.
Raw vectors and original response strings are copied as bytes, retaining
full-width integer text. Derived stdout/stderr files are decoded exactly
from the retained MCP bytes_hex fields and checked against stored lengths.

The six original jobs are listed in `summary.json`; each has an authoritative
terminal result and complete durable streams. Packaging itself performs only
file I/O. Its command receipt is published separately because it is produced
after archive creation. The final documentation is a separate explanation of
these completed results; the executed R1/R2 document snapshots remain intact.

## Scope

The 49 files are the measured source-control inventory, not the future native
build closure. The 14,114 text-interpreter calls/returns, 19 parses and 49,370
IR steps are counted separately from 14,092 corpus rows. No existing native
qualification is transferred to this new registry/source candidate. Ordinary
scalar build, host conformance and saved verification remain subsequent
phases requiring their own exact source/tool identities and actual records.

There was no Actions dispatch, paused-harness access, privileged execution,
default-route change or main-branch write in this work.
