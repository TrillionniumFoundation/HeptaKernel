# Native HIA readv/writev composition qualification

This directory retains the complete successful standalone campaign for the
native HIA adapter with SHA-256
c0d62d2fccf47979bc4da0995abe97e3dc455c2b5211d3770cc1cf1b4fbc2db3.
The separately qualified disjoint compiler is f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07.
Original owner, vector planner, RAM transaction and sequential admission bodies
are unchanged; their full body identities are retained in the build report.

| Check | Completed |
| --- | ---: |
| Directed full-byte native/model calls | 95 |
| Deterministic randomized full-byte calls | 350 |
| Execution-pin calls | 36 |
| Malformed shape, number, graph and pin calls | 67 |
| Protected-memory child probes | 11 |
| Actual Linux comparisons | 82 |
| Detected separately compiled wrong implementations | 8 |
| Rejected staged-byte corruptions before publication | 3 |

Each native/model call compares the complete request, user page, old reply,
private scratch and canonical state. The independent object/iovec model checks
visible state; the original providers are separately compiled with the locked
Core compiler for a complete scratch-byte oracle. Linux receives the identical
0x600000 user page through a host-only PIE C transport, including table/data
aliases. The observed kernel is Linux 6.18.64 x86-64, with its full uname string
in the summary. This is not a pinned Linux guest claim.

`raw-campaign-originals.tar.xz` contains all 1340 original campaign files:
frozen sources, raw request/arena/state before and after each native call,
all native objects and compiler receipts, complete loaded-text identities,
protected-memory observations, actual Linux binary input/output, control
sources and results, the three native compilers and their bootstrap reports.
The exact execution command, interpreter/host identity and exit code are also
retained. `artifact-index.json` lists every member's size and SHA-256. Every
member was read back and rehashed after archive creation.

`summary.json` records the successful result, 60 frozen source identities and
archive identity. The native function and every input were reread unchanged.
The fresh archive supplies evidence for the restored exact source; earlier
source-only and reconstructed checkpoints remain in Git history and do not
substitute for these actual executions.

The standalone bundle has five objects and uses the original unchanged native
prelink gate. Unified routing adds four new objects to its existing bundle and
uses the separately qualified 24-object gate; its host/guest acceptance is
recorded separately. This archive grants zero guest executions and makes no
claim of arbitrary address spaces, concurrent publication or faultable CPL0
copying. Full Linux acceptance remains **HOLD**.
