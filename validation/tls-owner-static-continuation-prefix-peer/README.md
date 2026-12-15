# Narrow continuation branch-prefix peer

Reviewed `19c7368ce01635ecedf7878e41b788a717cc90e9`, parent `27301acb60f2a7c51e8eea4d17e6e1761d91c701`, with no definite source blocker. This is an independent source-only addendum to full parent peer `d22854ef9641b9fe9fdee667be83ad4acfaa6a82`; no Python/AST/shell/module/compiler/native/guest execution or ref movement occurred here.

The old branch prefix matched the existing TLS-call producer's `codex/hia-tls-*` push filter whenever the continuation tool changed. The new prefix `codex/hia-c36-static-continuation-` removes that specific overlap. The complete legacy workflow was independently read, and all five new workflow filter/job-guard occurrences agree with the sole runner assertion. Manual dispatch still encounters all four repository/branch job guards. Root separately reported a full 295-workflow selector check selecting only this continuation; that complete selector execution is attributed to root, not repeated by this peer.

The complete three-file forward and reverse patches match. Forty runner definitions remain byte-identical; execution_context changes only its branch-prefix assertion. All eight preflight definitions and all twelve shell blocks are byte-identical. The runner's exact new 78,620-byte SHA256 `66e0400ff126dad9ffd031ff0d8abc448a95ea0e50b6ce722a4be3bd880b8240` equals the new preflight literal. No other source pin changes.

The four complete phases, original two workflow bodies and 66 assertions, original whole-image stack limits, 228 runtime plus one producer-only source custody, scoped module absence restoration, truthful external runner copy, one-use Popen/spawn pairing, ctypes restrictions, archive/source/manifests and failure artifacts are unchanged. All prior c36 cancellation and source-review identities remain intact. Root's reported 231 AST/12 shell success is source parsing only and grants no continuation phase or guest result.

Exact identities, whole-definition and shell-block digests are in [source-inventory.json](source-inventory.json); findings and attribution are in [report.json](report.json).
