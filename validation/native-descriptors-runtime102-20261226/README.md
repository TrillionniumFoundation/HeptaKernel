# Runtime102 descriptor original-main execution

A fresh campaign of the complete original descriptor main passed, followed
by a separate full readback process. Both jobs reached authoritative exit 0
with complete, durable stdout/stderr.

| Observation | Actual result |
| --- | ---: |
| Original ordinary descriptor calls | 5,482 |
| Accepted / refused ordinary calls | 113 / 5,369 |
| Original guarded child calls | 9 |
| Compiled source-mutation calls | 6 |
| Total new native calls | 5,497 |
| New HIA compiler / ordinary linker executions | 12 / 6 |
| New guest executions | 0 |
| Complete saved payload bytes replayed | 35,084,800 |

The original main executes its frozen runtime101 report and host library.
All eight complete boot-graph objects are byte-bound to both forms of the
independently verified runtime102 image. The original verifier does not
receive the candidate report. No original source, validation function or
historical receipt was rewritten.

Source commit: `4ac85e04853210072033add5a22e50e23ad3f553`.

Candidate build report SHA256: `8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`.

Candidate image: 2,519,212 bytes,
SHA256 `11bcfd4b7e908ce15a429b989cee1015092aed7ed351976cc4da4a9be83399ee`.

`descriptors-evidence.tar.xz` preserves the entire new campaign directory,
source snapshots, complete compressed trace, six native mutation sources,
both compiler outputs, objects, linked libraries and reports. It also
includes the outer execution and independent readback records and logs.
`manifest.json` records every original path, size, SHA256 and mode. Remote
and local checks independently verified every member; `transport.json`
records fixed-version chunks and the local complete archive check.

Archive: 2,368,388 bytes, 696 members,
SHA256 `d5c0de7cd0b69a3ec48894d53aa5e43ca3d3b959046eb3079a6e66cd9f17594a`.

The independent reader replays all 5,482 ordinary payloads and derives the
expected wrong-output hashes of all six source mutations. The mutation
observer retained hashes, and the guarded children retained aggregate
results; neither is described as complete saved canary replay. Readback
adds zero native, compiler, linker or guest executions.

The original Make recipe was checked; its original main and frozen-open
wrapper were executed directly. The surrounding Make target was not
invoked. This adds one distinct original consumer target to runtime102
host evidence. It establishes no guest LIDT/LTR activation or host physical
provenance, does not qualify another candidate, and does not promote the
full runtime. Full Linux acceptance remains `HOLD`.

Two earlier source-preparation failures remain retained: source-r1 Git
fetch timed out; source-r2 stopped on a missing source file. Neither ran an
original main. Source-r3 materialized 6,830 tracked non-validation files and
checked their exact Git blobs. README.md was not materialized and is outside
the execution closure. No native call is credited to failed preparations.
The prior runtime101/runtime102 build trees, compiler and original library
remain external dependencies for the full verifier. This archive preserves
the complete new run and the identities of those external dependencies.
