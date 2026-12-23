# Ordinary Linux time64 supplied-value object: preserved build and saved readback

This capsule preserves the immutable source preparation, the explicit source/qualification preflight, one fresh ordinary object build, and one later saved artifact readback. The time64 subject library was never loaded or called. There is no syscall, clock-hardware, guest, privileged, default-runtime, or paused-harness execution.

## Actual execution boundaries

- The first pure-I/O preparation failed because a shared lock had identical bytes but different modes in two distinct ancestors (0600 and 0660). That original failure and tree remain preserved. A separate preparation retained the selected source's original mode and separately preserved the alternative ancestor.
- The source/qualification preflight read all 57 declared source files, loaded 12 project modules, and checked 9 direct qualification files. Its full process recorded the normal CPython ctypes initialization PyDLL(None) event. The bounded preflight phase itself started no process and performed no ctypes operation.
- The one fresh build executed 2 identical Disjoint time64 compilations, 1 Core compilation of the unchanged published ordinary admission gate, and 1 call to that original gate. The gate's library and the unchanged read-only-input transport's libc handle were the only additional loads. The time64 library was linked and inspected as bytes only.
- The fresh build ran one complete-text objdump process, then analyzed the entire reachable call graph of each of the five exports. The later saved readback ran one separate objdump process and recomputed all five bounds. Both complete decoder inputs, empty stdin, argv, stdout, stderr, status, tool identities, and graph bindings are retained. The saved phase compiled nothing, invoked no gate, and loaded/called no subject.
- The unchanged policy is required = 3 * (complete_body_bound + 8) + 4096 <= 65536. Required bounds are 13072, 13648, 11008, 13504, and 14176 bytes for ns_to, to_ns, validate, compare, and add_safe respectively. This is a standalone bound; no bootstrap/interrupt/whole-image stack claim is made.

## Files and restoration

The manifest binds every archive member's bytes and mode, plus its exact original absolute path. The archive includes the 57 current source files, all 9 direct qualified compiler files, all 116 fresh graph files, complete saved output, preparation and preflight records, both outer execution audits, full original MCP records, and each completed durable runtime job directory. The first preparation failure is included separately. The exact ld, nm, and objdump binaries are retained; the Python interpreter and normal system environment remain explicit identity references, not a claim that the complete operating-system runtime has been captured.

The source, output, and tool roots in the original receipts are absolute. Restore to those paths when invoking the unchanged saved verifier; silently rewriting receipts or replacing source paths does not preserve this qualification. Do not load the subject merely to inspect this capsule. Archive readback is pure byte/mode verification and does not execute any compiler, decoder, gate, or subject.

All previous source/model control results are provenance only. This build did not rerun those controls. The capsule is an execution-evidence package, not a proof authenticating an arbitrary hostile report author.
