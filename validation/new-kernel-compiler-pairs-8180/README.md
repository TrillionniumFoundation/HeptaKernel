# Rebuilt kernel compiler and complete ready-claim module

The fixed kernel-compiler source was reconstructed, a new compiler was built twice, and the current complete `src/x86_native_ready_claim.hepta` module was compiled twice. Both pairs completed with exit 0, empty stderr, and identical complete outputs. Independent reviews read the saved original inputs and outputs without replaying the producers.

## Actual build chain

| Stage | Input | Complete output | Original terminal |
| --- | --- | --- | --- |
| Source construction | 22 pinned Hepta sources, 377,776 B | Historical source: 570,742 B; new derivative: 570,753 B | `df849d`, exit 0 |
| Compiler generation | Ordinary compiler `56a78bd5` and derived source `0c525556` | Two identical 844,026 B compiler files | `0de023`, exit 0 |
| Ready-claim compilation | New compiler `a7b833c6` and current source `e84c5d49` | Two identical 6,888 B kernel objects | `9afe77`, exit 0 |

The historical source's full SHA-256 is `42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715`. It has 133 functions, 1,847 blocks, and 9,560 operations. The new input changes only the first line to the explicitly supported `hepta.hia.link-compiler.v1 selfhost_exec` profile; the 570,701-byte suffix is unchanged. The actual kernel module retains its kernel-tlb profile.

The new compiler's full SHA-256 is `970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4`, equal to the identity in the preserved historical log. The historical ZIP/binary payload was not downloaded. Historical runtime results remain separate observations.

## Module layout and call targets

The object's full SHA-256 is `2f41d884c90b644b3eb519d2d1690595e4df32a786e407a4c7f650d0ac9580c7`. Its complete 6,203-byte text has SHA-256 `adb2655bf15b79248bea9ad5caa117307d2128813190e1c0bcdc1ee949c1e4e4`.

Independent review checked the whole ELF header, seven sections, four symbols, ten padding bytes, the GNU non-executable-stack marker, both public wrappers, and all text instruction boundaries. Exports remain `f0/f1`; `f2/f3` remain private. Undefined symbols and external relocations are absent.

| Relationship | Call offset in text | Target offset |
| --- | ---: | ---: |
| `f0 -> f2` | 3,009 | 4,057 |
| `f2 -> f3` | 5,448 | 5,608 |
| Public `f0` wrapper -> body | 6,120 | 2,011 |
| Public `f1` wrapper -> body | 6,189 | 0 |

All 1,025 instructions were sequentially decoded for this fixed emitter vocabulary. All 73 direct branches remain within their corresponding function and land at decoded boundaries. Two locked compare/exchange instructions and one fence remain in `f0`. The full 79-byte and 69-byte wrappers match the fixed emitter. These checks establish static layout and call targets; runtime atomic concurrency and complete machine semantics remain open.

## Retained records and review

[compiler-build/report.json](compiler-build/report.json) and [kernel-object/report.json](kernel-object/report.json) retain both original child results and full output identities. Adjacent original-execution files bind each successful outer terminal to the original stdout/stderr and first whole readback. A saved PASS report requires its original exit-0 terminal.

[custody/archive-manifest.json](custody/archive-manifest.json) covers all **34 original files, 4,057,718 B**. The complete 824,414 B gzip is stored in three ordered base64 parts. Every member was compared with the original, every original was reread unchanged, and ROOT decoded the remote parts and checked the whole archive hash. Members are retained as mode 0600 data; original modes are separately recorded.

The source constructor and its original execution are in [the reconstruction packet](../kernel-compiler-data-source-reconstruction-8180/README.md). [Observer source history](history/observer-source-history.json) retains the initial revision, review-driven changes and intermediate edit/syntax observations. Only the final observer revision was executed.

Independent review packets:

- [Constructor output and specification binding](../new-kernel-compiler-construction-peer-8180/READY.json).
- [Observer source](../new-kernel-compiler-pair-observer-peer-8180/READY.json).
- [New compiler pair and historical hash](../new-kernel-compiler-pair-peer-8180/READY.json).
- [Complete module layout and internal calls](../x86-ready-claim-kernel-object-data-review-8180/READY.json).

## Integration status

The current module's missing full kernel-profile compilation and its compiler-build prerequisite are closed. The earlier pure arithmetic slice's ordinary C unit remains a separate finite qualification. This chain adds four host compiler calls, zero target object executions, zero native units and zero guest boots. The 29 indexed component scopes and seventeen whole-system acceptance gates are unchanged.

Atomic claim concurrency, scheduler behavior, remaining caller integrations and complete Linux coverage remain open. The original producers have finished; saved records support further review. Previously stopped native transport, owner/loading and guest paths remain stopped.
