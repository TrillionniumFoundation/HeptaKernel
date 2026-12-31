# Complete joined exec stack replay, 2026-12-31

The corrected checker analyzed the unchanged eighteen-object build from CI run
[52937462963](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52937462963),
source head `d603d4ef82362035030e9e1e0c90d8851acbb446`.

The original CI stack result remains `FAIL`: its text-only padding predicate
rejected `66 90` at `0x5981e`, displayed as `xchg ax,ax`. A fresh invocation of
the original checker reproduced that failure. The fixed checker then completed
both candidate evaluations using the same original 390 source inputs and
526 artifacts, including all eighteen objects and twenty-three external rel32
bindings. It did not recompile or execute the generated graph.

| Measurement | Result |
| --- | ---: |
| Entry-relative upper bound | 31,976 bytes |
| Including the external CALL return address | 31,984 bytes |
| Existing three-times-plus-4,096 policy | 100,048 bytes |
| Candidate 65,536 | `MARGIN_INSUFFICIENT`, deficit 34,512 |
| Candidate 262,144 | `STATIC_STACK_PASS`, capacity above requirement 162,096 |

Both final reports have `complete_input_readback=true`. The entry reaches
316 functions and 82,288 instructions; the independent union of all 23 exports
covers 324 functions and all 83,738 native instructions. The full decoder covers
83,756 instructions, including 18 exact padding instructions occupying 99 bytes.
The complete longest chain contains 14 entries. No indirect call, recursion,
unknown reachable instruction or unmatched native instruction remains.

## Files

- `candidate-65536.report.json` and `candidate-262144.report.json` are the complete
  original outputs of the two successful analysis runs. The first has a genuine
  policy refusal, not an analysis failure.
- `summary.json` preserves the key numerical results and scope.
- `padding-observation.json` records every original padding address, original
  decoder line, raw bytes and adjacent object.
- `boundary-controls.report.json` preserves three full CLI refusals and seven
  direct padding/region controls. Copied manifests were updated consistently:
  an unknown builder, a same-sized change to a successful builder check, and
  actual gap bytes changed to `31 c0` all remain rejected. Changed ELF bytes
  were only read as data.
- `original-evidence.index.json` binds 2,276 regular-file members, their modes,
  sizes, hashes, source paths and the 33 archive parts.
- The archive is 6,404,020 bytes, SHA256
  `d5d68d69cced72db27515f39c42d60e4d9a604eb520f8160f55f8dd3ac753cad`.
  Its uncompressed payload is 92,649,967 bytes. Every member was read back from
  the completed archive before publication.

## Restore and repeat

Place all archive parts, the index and this restore script in one directory:

```sh
python3 -I -S -B restore.py --output /absolute/fresh/restored
```

The script verifies every part, the complete archive and every restored byte
and file mode. It launches no archived code.

The restored tree contains `static-build/`, `original-ci/` and `replays/`.
The original CI failure, build commands/streams, fresh before/after checker
commands/streams, complete decoder output, function reports, exact checker
sources, and complete negative-control inputs/outputs are retained.

Run the corrected archived checker or the matching repository version:

```sh
python3 -I -S -B \
  /absolute/fresh/restored/replays/checkouts/padding-fix/tools/check_disk_init_exec_path_prepare_stack_v1.py \
  --evidence-root /absolute/fresh/restored/static-build \
  --output /absolute/different/fresh/stack-262144 \
  --candidate-bytes 262144
```

Use another fresh output for 65,536. A GNU objdump on PATH and the recorded
Python checker inputs are sufficient; no HIA compiler or generated library
load is required. Original absolute paths in retained reports are historical
provenance; the checker relocates the complete build evidence.

The corrected checker is 36,080 bytes, SHA256
`692ae7402d40f6af182b50658fbc562115bc64e5148a2639d6c7f0c555b6bec2`,
Git blob `43693eb80fb7f50f9fcecc22e9de38db0b50dffd`. It admits only the two
complete reviewed builder identities and records the selected identity.
The original image remains 564,744 bytes, SHA256
`4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2`.

## Scope

This is a synchronous stack-pointer/frame-access bound for the standalone
joined entry. It neither includes a future syscall/callback caller nor proves
fault, IRQ, nested or reentrant stack use. The existing syscall/IRQ capacity
reference is 262,144 bytes; the fault capacity remains a separate 16,384-byte
obligation. The 65,536-byte candidate was a standalone diagnostic, not the
configured syscall default.

No generated subject was loaded or executed in these replays or controls.
No physical copy or guest ran, and no kernel stack extent or default changed.
`runtime_qualified=false`, `default_runtime_adopted=false` and
`full_linux_acceptance=HOLD` remain explicit.
