# Main Make execution of positional-vector guests

The actual repository `make test-guest-native-vfs-preadv` invocation exits **0**
after integrating the common 20-object router and the dedicated guest profile.
The six PC/Q35 executions pass: two production runs and four precise compiled
wrong-result/half-scatter detections. This is the complete final r2 campaign.

The production pair observes **146 raw captures**, **132 common routes**,
**46 positional-vector calls** and **4 original readv/writev calls**. Across all
six runs there are **330 captures**, **292 routes**, **78 positional-vector
calls**, **4 original vector calls**, and **6 real file-exec publications**.
Every route observes full request224, arena33272, canonical9024 and user4096
bytes, with the original fixed staging views, guards and execution pin.
The production bundle contains 22 admitted objects; controls contain 24.
The original 24-object prelink gate remains unchanged.

The identical 3821-byte ELF also passes on actual Linux 6.18.64. Its digest is
`eb4b7dadb6ff401b1c4f864d9ef350d583039b083570d168685e6ea1c004ef81`;
its final beta bytes are `55565859474f21000000585947`. This host execution is
not described as the pinned Linux 7.3.4 kernel.

All **258 frozen inputs** were reread against the integrated files. The
original work-branch guest has two individually reviewed one-line integration
differences, recorded in its `integration-source-review.json`; this complete
main invocation executes the resulting current files. No source-review or
archive operation adds guest execution credit.

`execution-artifacts.tar.xz` retains the full run directory **and** full
isolated workspace, including the base native object builds, frozen source
originals, original report, actual Make command, stdout and stderr. It has
**2530 original files**, **139,788,471 uncompressed bytes**,
and **3,773,676 compressed bytes**. Each member's bytes, mode and SHA-256
were checked by readback. Archive: `52877f541318f38cce57b98ce6508114e89e0f998e897de655aa5e0b9c5a9622`.
Original report: `ee49d408ea929b0f9303d0037e84c7da37a476d72dae292865e0cf301a2e449d`.

`invocation-artifacts.tar.xz` additionally retains the exact Makefile, new Make
fragment, six hash-bound native compiler executables and QEMU launcher. Its
9 members were also read back; SHA-256 `6f5c10ce0ce5551e37f4fdb725d1e77c8a32e337fc73253cd162ee85d178c6ff`.
The QEMU ELF identity is bound separately in the original execution report.
Both packing scripts and all member indexes are retained.

## First attempt and recovery

The first actual Make attempt exits **2** before any guest starts. Compilation
fails with ENOSPC; the subsequent report write also runs out of space. The
partial workspace, original stdout/stderr and command are retained in
`failed-r1-originals.tar.xz`, with 1685 members and SHA-256
`5d4dcbefed29ab99d60a931786e2a5e5e1b05dc08daee4d906d71edac3bf1c89`.
It receives **zero guest execution credit**. The later parser error is a
consequence of the empty report, not a separate target-code finding.
Already-published old campaign directories were compared file-by-file with
their retained archive indexes before their duplicate local outputs were
removed. The new r2 invocation then ran from a fresh workspace and passed.

The fixed window, two RAM inodes, eight FD/OFD slots and exclusive ownership
remain bounded. General faultable copying, concurrent unmapping, other file
types and complete Linux semantics remain open. **Full Linux acceptance is
HOLD.** No hosted CI success is inferred from this local execution.
