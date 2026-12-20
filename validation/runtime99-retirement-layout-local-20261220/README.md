# Executed runtime99 and retirement layout checks

The unchanged integration candidate
`4b0d21bc08573d33da49227ba59acefed6219027` passed its source-union check,
the original two-assembler layout campaign, and a separate saved-result replay
in a clean isolated checkout on 2026-12-20. These are new local executions of
those three commands. They add two host assembler invocations and zero HIA
compiler, native-subject or guest entries.

| Command | Result | Elapsed seconds |
| --- | --- | ---: |
| `check_runtime99_retirement_integration.py` | `PASS_SUCCESSOR_SOURCE_IDENTITY`; exit 0 | 1.122 |
| `check_runtime99_boot_layout.py` | `PASS_RELATIVE_LAYOUT`; exit 0 | 2.299 |
| `check_runtime99_boot_layout.py --verify-saved` | `PASS_SAVED_RELATIVE_LAYOUT`; exit 0 | 2.518 |

All three original stderr files are empty. The source guard checked the full
595-path union, including the 522 original runtime99 inputs and all 175
retirement-import blobs. The two real `as --64` invocations produced the
complete legacy and runtime99 relocatable objects. The original six source
controls and five object controls passed, as did the unchanged v1 binding
replay and four exact source-identity rejection controls.

The relative-layout comparison retained the complete data bytes, all 17 data
relocations with targets/addends, all absolute symbols, every original
data/BSS symbol through the explicit descriptor-slot correspondence, and all
four original stack boundaries. Both original workflow assertion blocks and
the derived main workflow assertion block were executed by the checker.

## Complete bounded evidence

`complete-layout-evidence.tar.gz` contains all 19 original files: the complete
qualification and saved-verification reports, both assembled objects, their
stdout/stderr, the historical v1 replay source files, and all three command
stdout/stderr files plus the command receipt. `manifest.json` records every
member's full byte count and SHA-256, the complete archive identity, elapsed
times and execution scope. Every archived member was read back byte for byte
after publication. The complete uncompressed payload is 788,097 bytes.

Reports retain their original absolute checkout and output paths. The saved
replay was executed there before this evidence-only commit; relocating the
archive does not assert another original-checker execution. The source tree
was clean before and after the qualified commands. The archive and this note
are subsequent additions and do not relabel the qualified source commit.

The original commands are:

```sh
python3 -I -S -B tools/check_runtime99_retirement_integration.py
python3 -I -S -B tools/check_runtime99_boot_layout.py \
  --output build/owner99-layout-20261220
python3 -I -S -B tools/check_runtime99_boot_layout.py \
  --output build/owner99-layout-20261220 --verify-saved
```

Reproduction requires the fixed historical commit
`63a0859c37fa9f463363284a5dfbea86e35cdbe0`, the complete referenced source and
evidence inputs, an assembler and a fresh first-run output directory.

## Remaining execution boundary

This result closes the previously unexecuted source/layout checks at the exact
integration candidate. Relative object layout does not establish final linked
placement, resident fit, complete native graph behavior, physical workspace
ownership, live retirement or task activation. Fresh owner-v2 graph/host
qualification, the complete runtime build, its four stack proofs and guest
campaigns retain their own evidence requirements. The separate 82-target
matrix and full Linux acceptance remain open. `runtime_qualified` remains
false and `full_linux_acceptance` remains `HOLD`.
