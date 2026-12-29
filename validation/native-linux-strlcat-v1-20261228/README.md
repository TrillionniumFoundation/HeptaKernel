# Native Linux strlcat retained evidence

The original r1 campaign contains 4,342 native calls, 2,440 exact pinned Linux C comparisons, 146 protected-memory/shape calls and four separately compiled incorrect implementations. Seventeen saved-data replay tests pass. All original reports, shared objects, compiler outputs, C oracle sources, full-buffer journals and replay log are retained in `evidence.tar.xz`.

`manifest.json` enumerates every archive member by size, POSIX mode and SHA-256. Run `python verify_capsule.py` to verify all members without extracting or executing code. `native-report.json` is a readable copy of the original report; `receipt.json` summarizes only this campaign.

Compiler binaries are not duplicated here; their exact identities and qualification appear in the original build reports. The earlier native Linux string-copy capsule retains the matching toolchain binaries. Original reports preserve absolute execution paths; source reproduction uses the Make targets in the component documentation. Zero guest executions and no default-runtime adoption are claimed.
