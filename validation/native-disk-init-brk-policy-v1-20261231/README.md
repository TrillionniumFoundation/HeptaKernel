# Native brk policy and capture evidence

The r4 ordinary-buffer campaign passed on source commit `9bc665e1284094caac8bfe6afa46c984a44af312` (2026-12-31 America/New_York).

| Actual observation | Count |
| --- | ---: |
| Compiled correct and incorrect modules | 9 |
| Identical-pair empty-PATH subject compiles | 18 |
| Correct boot calls | 529 |
| Correct capture calls | 281 |
| Incorrect-source calls across seven detected controls | 487 |
| Guest executions and physical brk campaigns | 0 |

Correct standalone stack requirements were 41,872 bytes for boot and 19,360 bytes for capture, within 65,536 bytes. Complete native text, ABI, ordinary prelink admission, loaded RX bytes, compiler identities and all source inputs were verified. Whole-root observations cover literals, retained allocations, guarded/read-only roots and malformed-length NULL calls. Both foreground process groups completed without live members.

`build-report.json`, `host-report.json`, `commands.json` and `completion.json` retain the actual results. `manifest.json` identifies every byte and mode in `evidence.tar.xz`: all campaign outputs, 179 source inputs, both retained compiler profiles and the stage driver. `capsule-readback.json` records an actual full reread of all 521 archive members, totaling 18,534,338 unpacked bytes. Packaging invoked no target.

Archive: 751,832 bytes; SHA-256 `c598bae6f00bae7ca5dafdfcc24b56df32da1ce69b30660a4db5100cd55ee395`. Original absolute paths are represented beneath `files/`; the archive does not install them.

Protected allocation custody, boot/configuration ordering, prepared-coordinator physical integration, whole-runtime stack and guest qualification remain separate gates. The default runtime was not adopted. Full Linux acceptance remains HOLD.
