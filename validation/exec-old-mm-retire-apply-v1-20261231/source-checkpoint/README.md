# Private old-MM retirement application: initial source checkpoint

This directory retains the complete actual author AST, generation, exact
`--check`, and four source-shape rejection-control results. These are source
operations only: zero compiler invocations, zero HIA interpretations, zero
generated-subject or guest executions.

The four new repository deliverables are the author, HIA source, ABI and document.
`source-input-manifest.json` records their complete bytes/hashes/modes and the
six original dependencies, whose exact Git blob identities were checked against
the fixed parent tree. Original dependency bytes remain in that immutable Git
tree; this directory does not claim to contain a copy of every repository file.

`source-preflight-01/` preserves each actual child argv, cwd, timeout, stdout,
stderr, exit code and complete report. `run_source_preflight.py` is the exact
driver used. The three child processes exited zero.

`source-shape-controls-01/` retains all four complete deliberately changed HIA
text inputs and their actual rejection report. The controls changed the original
PMM result width, omitted the first local scratch-view loan ending, added an
unreachable block, and changed the entry edge's root kinds. The historical label
"unended-read-loan" identifies the first local scratch-view control; that actual
view is a mutable scratch borrow. No changed HIA text was compiled or executed.
`source-shape-controls-process/` retains the actual control process streams
and exit zero; both its driver and supervisor are retained.

The generated HIA source is 39987 bytes, SHA256
`8064e3efc1d668106598bea557636e28fc79c2b645195945a4a4805366041c6b`. It has thirteen reachable functions, four exact ordinary
imports, six public machine argument words and four byte helpers with complete
inverse equality to the fixed joint owner.

Full 4096-byte PMM transition checking includes all arenas and capacity bytes.
Actual after metadata is inside the private candidate. Only two complete
metadata scratch buffers are reserved. The output is speculative data, not
physical release or lease-transfer authority; compiler, functional, whole-graph
stack and runtime qualification remain unclaimed.

The pending constructor's separate original 35-case process remains UNKNOWN.
It was not restarted; its post-disconnect missing-root/process readback is
retained in the existing pending evidence directory.
