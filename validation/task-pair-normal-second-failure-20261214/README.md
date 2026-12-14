# Second task-pair normal CI failure — preserved

Exact source 21b64de2ffac51d481bb7a11da88472b279b3f2e ran in Actions
49410446648 / job 152083943329. The canonical feature-inventory correction
passed the actual five-compiler, native graph, eight-image, model and
separate preflight stages. The old serialized-proof readback blocker is
closed by this run. Eight pure model histories contain 60 modeled owner
entries; those counts remain distinct from actual guest entries.

Step 17 launched the normal matrix. The driver reached the branch after
finding the unique normal serial success marker, then cpu_registers failed
its literal TSS64-busy assertion before complete post-halt observation.
Thus at least one guest started. The exact total and actual owner entry
count remain unknown here until the original attempt and QMP artifacts
are read. This evidence does not replace that unknown count with zero.
No full task-pair runtime qualification, default wait4 support or resource
reclamation credit is granted.

The complete decoded original log is 183,813 UTF-8 bytes. Complete run API
JSON and explicitly labelled structured job/artifact summaries are retained.
The successful preflight JSON is extracted without rewriting its values;
the full original line, including its timestamp, remains in job.log.

Original artifact 16816879800 is 73,990,385 bytes with SHA256
90fc4d30a5a0b4f18baa72f1f3ee2a54f88554678015222b95f64516d5072516.
It remains the authoritative original ZIP; this evidence commit contains
its API identity, not the binary ZIP or an extracted member claim.

Read-only diagnostic source 12a8616bf76d5b78eb544b33ae4aceed7da47a2a pins
that original archive and prints the original QMP/attempt records without
launching any compiler, native subject or guest. No existing TSS parser,
stack proof or matrix assertion has been changed based on a guess.
