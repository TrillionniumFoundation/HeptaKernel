# Main Make execution of native vector I/O after exec

The actual repository Make target `test-guest-native-vfs-iovec` exited **0**
against the integrated common router and the explicit disjoint compiler path.
This is a separate complete execution from the original guest work-branch
campaign. Each campaign has six actual PC/Q35 runs; this repeat does not add
six runs to the older eight-group regression matrix.

The two production runs observe **146 raw captures, 132 common routes and 40
vector calls**. Two normally returning wrong-result controls and two normally
returning half-scatter controls reach their exact expected CPL3 `UD2` site.
Across all six runs, the retained report contains **330 raw captures, 292 common
routes, 72 vector calls and six actual exec publications**. Complete 4096-byte
user, 33264-byte arena and 9024-byte state observations are retained.

The identical final **3829-byte ELF** executes successfully on Linux **6.18.64**;
its SHA-256 is
`dbc8fcb6257547782bef1e763443b25465b96f3f1f7f904d3808e4686754bcd7`.
This is local Linux execution, not execution on the pinned 7.3.4 baseline.

All **249 frozen source inputs** match the integrated repository bytes after
execution. The exact Make argv, tool identities, original report, stdout/stderr,
complete run directory, complete isolated workspace (including base native
objects), and original frozen inputs are preserved. The source binding is
limited to these transitive inputs, not every file in the repository.

`execution-artifacts.tar.xz` contains **2323 original files**, totaling
**3,477,880 compressed bytes**. Every member's bytes, size and mode were read back
and checked against `artifact-index.json`. Its SHA-256 is
`7795d814b59ab6da7bc6537e40bb5192de395fab5cebdde45387922ebbb9b4b1`.
The original passing report SHA-256 is
`bc0774715551eef39e1b696fd7036b221e4a004bffe69c7df5c55a5e8f581c5b`.

The retained `pack-evidence.py` documents the packaging and readback procedure.
A preliminary packing attempt omitted the derived workspace and was replaced
before publication; it receives no retained evidence credit. No VM execution
was inferred from packing or source review.

The staging entry still receives exactly 4192 bytes. Additional arena bytes
remain private kernel transaction storage. General faultable user copying,
concurrency and complete Linux behavior remain open. Boot and observation
assembly remain explicit. **Full Linux acceptance remains HOLD.** No remote
CI success is claimed here.
