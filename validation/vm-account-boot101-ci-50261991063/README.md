# Second boot101 build: original failure

Source `b1161076e2717739daf7df8b403bcd9b95598b23`, [run 50261991063](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50261991063), job `155022684873`.

The original 12 commands each started once, returned zero and produced an empty error stream. Object admission, assembly, the static ELF64 link and ELF32 conversion were reached. The parent build then failed in the saved-image check with `all named final ELF32 symbols preserve whole values`.

The complete original 70,542-byte failure is recovered unchanged from the official job log. The header and all 23 base64 protocol parts reproduce its byte count, SHA-256 and Git blob identity. See [the original failure](log-recovered-failure.json), [original protocol lines](failure-log-protocol.txt), and [ROOT provenance review](log-custody.json).

This checkpoint preserves the failed build and its 171 reported output identities. It does not qualify the artifact ZIP or either image from identities alone. Full original artifact-byte custody, the exact symbol mismatch and any narrow checker correction are separate follow-up work. No original compiler, assembly, link, conversion or guest command was replayed to recover this failure.
