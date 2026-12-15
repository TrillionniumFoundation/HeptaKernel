# Independent source review: strict XZ mapping journals

Reviewed source: `a6fb6989aa25642308804f32f65bb5c62a1c9ab3`.
Baseline: `aeae4fc530d733e8a3f6ece377deafe10413c880`.
Intermediate codec-only candidate: `31c94f23661ed4eeb429f4ea6900466ef2781f1c`.

The final source has no remaining definite blocker found in this independent review. This is a source review, with zero Python/model/compiler/native/guest executions and no ref update. The 7,940-case design and six measured object pins are preserved; this review does not report a new behavior run.

The intermediate candidate used ordinary LZMAFile readers. Fixed CPython v3.13.5 source shows why decoded EOF alone does not require the entire physical file to be one valid XZ stream: the shared decompression reader can ignore a non-XZ suffix after a valid stream. This was a source-only finding, not an executed failure. The final 912-byte helper uses a single bounded FORMAT_XZ decompressor, requires its end marker, rejects unused data and a further physical byte, checks the compressed byte count, and rereads the whole-file identity. The original four JSON EOF checks and prepared inventory EOF remain; whole compressed identities are checked again after replay.

The complete 60,209-byte final host was reconstructed forward from the 58,906-byte baseline and backward to it. Of 35 original top-level function/class regions, 33 are byte-for-byte unchanged. Only execute and replay change for the codec; one strict stream verifier is added. The report does not claim the two changed helpers are unchanged. The entire 73,415-byte behavior workflow and all six original static step bodies remain exact.

Full raw JSON fields, complete payloads, guards, addresses, return values, attempts, returns, dormant-root snapshots, lifetime continuity and permanent retirement remain intact. Writers close before their successful identities are recorded. Per-row flush does not guarantee durable storage or a complete stream after an interrupted process; partial output remains partial evidence.

## Evidence

- report.json records findings, limits, design counts, exact native pins and six static step identities.
- source-inventory.json identifies all directly compared files.
- transformations.json records every codec line replacement, full strict helper, replay insertions and all definition identities.
- cpython-v3.13.5-lzma.txt and cpython-v3.13.5-compression.txt retain the exact primary source used for the EOF finding as inert text.
- candidate-compare.json records that only the host and host document changed across the two source revisions.
- manifest.json binds every payload in this review.

Selective adoption must preserve the already corrected JSON-stable mapping builder `0fdb7e3e7c2eb048c3c042de01cde6b32c34c8f0`. This historical candidate parent must not replace the newer source frontier. Later mapping/retirement phase changes are outside this review.
