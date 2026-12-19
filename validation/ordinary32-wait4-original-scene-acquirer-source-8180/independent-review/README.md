# Independent source review: original wait4 scene acquisition

The complete reviewed collector is `tools/acquire_ordinary32_wait4_scene_once.py`, Git blob `48a70654df95ee567dcd5ab02bd0c3437bbe20b6`, 62622 bytes, SHA256 `5f21ec1d8f9a97c0e42ec65f7e1d368d736bbb7f32cda8d15a167287c9f956fe`.

**The source review is complete with no remaining finding in this version. Actual acquisition and runtime qualification remain unobserved.** The author's five-leaf package and frozen consumer contract were fully read and hashed. This packet contains no actual acquisition request or successful original receipt.

## Source findings

ROOT's initial finding was addressed by checking isolated CPython/Linux with `-I -S -B`, optimization disabled, `__debug__`, and one initial main thread. Independent review found two deadline issues: inherited blocking of the deadline signals, and arming a fresh relative timer after recording an absolute expiry. The final source rejects blocked SIGALRM/SIGUSR1 before starting the watchdog and arms only the positive remainder of the original deadline. Retention and close do not clear or extend the hard timer.

The complete source changes were checked forward and backward. All 36 non-Clock top-level functions/classes remain byte-identical. These are source relations, not Python runtime tests.

## Data boundary

The reviewed call graph has seven GET requests. API authorization is restricted to the exact GitHub API origin; storage redirects use separate headers without the token. Whole responses are bounded, retained and reread.

The externally fixed whole ZIP identity is checked before member access. Every original member must pass complete validation before the first scene file is written. A second member pass makes 0600 data copies and rereads them. The complete log's three transfers must match the saved report, object and native file. The exact receipt and five-file server tree match the frozen d497/df586 interface.

Success remains `ORIGINAL_SCENE_DATA_ACQUIRED_NOT_ADMITTED`. Acquisition does not replace the deeper preparer checks or execute a compiler, linker, model, gate, native image or guest.

## Verification limits

The 17 actual V8 controls cover seven source/identity/interface relations, five signal-mask set cases and five deadline arithmetic cases. Python, AST parsing, collector HTTP, ZIP parsing/decompression and original artifact validation were not run. No successful original receipt fixture was synthesized.

An existing receipt is invalid if finalization or process exit fails. The caller must retain successful terminal evidence and complete stderr; absence of a failure marker alone proves nothing. Hard termination can prevent marker creation.

Official Python documentation and pinned upstream CPython source were consulted for signals, HTTP body reads and ZIP CRC semantics. Their URLs and identities are recorded in `review.json`; they do not establish the eventual host's library identity or behavior.

The separate native transport/owner path remains stopped and its peer review remains incomplete.
