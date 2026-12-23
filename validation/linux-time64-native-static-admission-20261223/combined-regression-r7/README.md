# R7 combined time-value source controls

This capsule preserves one execution of each of the eight approved pure-control commands against the same frozen R7 checkout. All eight commands exited successfully, and their complete stdout and stderr are retained. The actual total is **131 tests**.

| Command | Tests | Authoritative job |
| --- | ---: | --- |
| Original native observer controls | 17 | 1a2a25806c3-d253-11fe3 |
| Original saved replay controls | 25 | 1a2a257fb11-d253-11fe0 |
| Ordinary ELF data controls | 13 | 1a2a257f43f-d253-11fde |
| Calendar observer controls | 8 | 1a2a25800b9-d253-11fe2 |
| Jiffies observer controls | 10 | 1a2a2587c66-d253-11ff1 |
| Jiffies adapter model controls | 6 | 1a2a2586131-d253-11feb |
| Readonly alias recorder controls | 35 | 1a2a2586b30-d253-11fec |
| Protected predicate recorder controls | 17 | 1a2a258737b-d253-11fee |

The commands use their original per-label idempotency keys and Python `-I -S -B` arguments. No failed control was replaced by a retry. Synthetic audit events, mocked command outcomes, and synthetic load records inside these tests are test data; they are not fresh native executions.

## Inputs and exact final reread

The preparation recorded **139 physical source/data files** and **9 qualified tool files**. A separate pure-I/O final readback, job `1a2a25a06d3-d253-1201f`, read every one of those files completely and confirmed its length, SHA256, Git blob identity and filesystem mode. It also checked that the source and tool inventories had no missing or extra regular files. The before and after identity documents are byte-identical.

The component declarations are 82 paths each for values, arithmetic, old-timeval, calendar and predicates, and 86 for jiffies. Their union is 116. The alias recorder declares 94 paths and the protected recorder 84. The physical 139-file checkout also retains the reviewed control scripts and exact historical ELF/data fixtures. These declaration counts are separate from actual functional read counts; this preparation uses AST/source inspection and does not claim a new module-load audit of the test processes.

The staged ordinary sources include the exact R7 generic and static helper plus the reviewed alias and protected-recorder changes. The raw static-parent builder is preserved as source data. No shared historical helper was modified. The creation-time selection still records the protected R2 review as pending; the later R2 17-test PASS is recorded separately, and the current combined 17-test run has its own original job and streams.

## Evidence layout

`manifest.json` maps every archive member to its exact original absolute path and its bytes, SHA256, Git blob identity and mode. The archive contains 231 regular members: the manifest and 230 original paths, totaling 10,048,366 original payload bytes. It includes all 139 sources and 9 tools, preparation metadata and original MCP records, all eight command requests and full outputs, the jiffies adapter's original report and input snapshots, and the complete final readback.

Original MCP JSON is retained as text, including complete 64-bit request fingerprints. No JavaScript numeric reserialization was used for those original responses. The original large integer data inside retained fixtures is likewise preserved byte-for-byte.

The packer reread every archive member against the original file and mode, rejected links, sparse files, duplicate or unsafe member names, and performed a final complete reread of all 230 original paths. `readback.json` records this result. The exact packer source, request, authoritative terminal response and full streams are retained in `pack-command-records.json`.

## Qualification boundary

This evidence contains no fresh subject compilation, decoder invocation, admission-gate call, subject-library load or call, alias-native campaign, protected-page campaign, guest run, privileged operation, syscall integration or default-runtime change. The earlier R7 23 static-source controls remain a separate cohort and were not rerun here. Existing native and guest evidence is not transferred to the changed R7 production sources by these results.

The six-component ordinary static-build requests are a later review stage. They are not executed by this capsule. No ktime or ctime source is included in the R7 six-component selection.

## Publication path

The completed capsule was first packed with the proposed internal prefix `validation/linux-time64-native-static-admission-20261223/combined-source-r7`. The final publication prefix selected afterward is `validation/linux-time64-native-static-admission-20261223/combined-regression-r7`. The original manifest and summary retain their preparation-time prefix; their source paths, member identities, results and bytes are unchanged. The publication packet maps the eight exact files to the final destination.
