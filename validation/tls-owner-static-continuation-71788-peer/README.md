# Independent source peer: cancelled-c36 TLS static continuation

Candidate: `71788dabefdd7aff88dbd53f931d9c3642e9bbdb`, tree `c4396c16cc6aabb34bc923fe0dd0930855c99615`.

**Disposition: source compatibility fix required.** This peer read the complete 66,064-byte runner, 32,315-byte workflow and 12,357-byte document, and independently reconstructed the two retained original workflow bodies. It performed no Python/AST/import, compiler, observer, gate, provider or guest execution and moved no ref.

## Concrete finding

The original audit hook permits a read-only `subprocess.Popen` event but unconditionally rejects `os.posix_spawn`. Fixed CPython 3.13.5 emits the former before choosing its eligible spawn path, which subsequently emits the latter. Absolute-path `run_git` calls with no cwd, including the phase's final source custody, are eligible on the pinned glibc environment. This is a source compatibility blocker, not an observed new CI failure.

The author and root were notified. A correction must authorize only the corresponding one-use exact Popen/spawn pair, retaining executable, argv, environment and active-call identity; arbitrary spawn permission would not preserve this coordinator's execution boundary. The author is preparing that correction and separate pure-source preflight checks.

The same fixed CPython ctypes source was read independently: Linux initializes its Python handle with `PyDLL(None)`, already permitted by this guard. This finding does not justify relaxing native symbol lookup or provider-library restrictions.

## Retained controls

The complete producer body is exactly the original after one enumerated print-to-return transformation. Its four assertion lines are identical. The complete final workflow body is exactly the original after eight enumerated transformations; all 62 original assertion lines remain identical and ordered.

The four dependent jobs retain initial complete binding, BUILDING verification, manifest verification and original final readback. All 103 objects, 30 control bindings, 31 direct call sites and four unchanged fixed-stack obligations remain in each complete pass. Original reports and images stay immutable; the new completed working dictionary is stored separately and is identified as continuation evidence.

Every successor binds the preceding uploaded artifact ID, manifest SHA, complete file set and bytes, phase, original source, author source and workflow run. Partial or RUNNING receipts are refused. The original manifest and final-source/readback APIs remain unchanged. All six tool pins match the saved original report projection.

## ZIP and source attribution

This peer independently bound all 20 external upload paths to ordinary tracked files in the original c36 project tree. Root separately read the complete original inventory (23,808,448 bytes, SHA256 `1c3eabff4e3bf8595ce11cc8bc41c9581e2d3796e49d5f7b7b9504c3f20f0670`) and reported that there are exactly those 20 outside files and no explicit ZIP directory entries. That complete inventory read is attributed to root; this peer did not decode the ZIP or full inventory.

The fixed archive remains 305,087,575 bytes, SHA256 `3c97fa18aa0b51fc980e19d657396e840116223fee061d0bb0c3d8df6a8476ea`, with 40,355 members. Original run 49480606898 remains cancelled and original runtime/report.json remains BUILDING. A later successful continuation would not grant runtime, IRQ-delivery, selected-task authority or default158 qualification.

The report contains full source findings, exact original-body substitutions and the 66 unchanged assertion lines. The inventory records all read source identities, 19 selected original function identities, both primary CPython file identities, workflow jobs and independently checked external Git paths.
