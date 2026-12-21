# Locked-compiler callback wrapper stack evidence

This package retains the fresh component build and static object regression for
published commit `d863f99caecd654f55da3a8747e1b3fb5ca6f0c9`, tree
`4698208df3da6534deff4f7bf8ad047253d72f4e`. The local implementation commit is
`5142e9583b75b04d6e666259b4c0dd2b8d201637`.

The regression consumed newly compiled, source-bound dispatcher and original
finish-provider objects. It disassembled their linked text and analyzed their
complete call graph without executing either object or a changed image. The
archived source copies were compared with their live inputs and the actual Git
blobs of the published commit. All 170 component inputs and all 205 static
regression inputs match. The same comparison includes the 548-input default
runtime source closure and the callback CI workflow: 549 unique paths in total.

## Observed graph and stack costs

The dispatcher has 997 bytes of text. Its exported ABI wrapper starts at object
offset `0x382`; that wrapper calls the internal body at object offset zero.
The body owns the single external relocation at `0x2ab`, corresponding to its
CALL instruction at `0x2aa`. That relocation targets the original 3979-byte
finish-provider object, whose export starts at offset `0xf32`.

| Retained contribution | Bytes |
| --- | ---: |
| Dispatcher export wrapper frame debt | 136 |
| Wrapper-to-body return address | 8 |
| Body frame debt before the external provider call | 968 |
| Body-to-provider return address | 8 |
| Complete original provider export bound | 2232 |
| Complete dispatcher entry bound | **3352** |
| Callback prefix and entry return address | 224 + 8 |
| Complete callback finish peak | **3584** |

The provider's 2232-byte bound includes its own exported wrapper and all
reachable internal functions. The report retains seven analyzed functions and
the actual external call, its local 3208-byte bound, the complete entry-to-call
path, and the cumulative 1112-byte debt before that external call.

Seven decoded refusal controls passed: changed relocation offset, wrapper
bypassing the original relocation, calling an internal provider body instead of
its export, recursive wrapper, missing ordinary body return, changed provider
export map, and a provider graph outside its declared original object. All
changed instructions remain unexecuted data. Native subject executions, guest
executions, privileged executions and changed-image executions are all zero.

This is component and static graph evidence. A fresh complete runtime build and
its guest campaigns remain separate obligations. `runtime_qualified` is false
and full Linux acceptance remains `HOLD`. Earlier runtime build failures and the
separate `97c05584` callback evidence are unchanged.

## Archive

`artifacts.tar.gz` contains all 579 regular files from the fresh component,
compiled-stack regression and source-equivalence directories. These include
the original provider build, raw object/compiler outputs, linked library,
complete source snapshots, controls, measured function graph and command
records. The external locked compiler binaries are identified by hashes and
their qualification receipts; the archive does not duplicate those binaries.

`artifact-manifest.json` records every member's byte length and SHA-256.
`source-equivalence.json` records the matching published Git blob for each
source. The archive was reopened and every member checked without extraction.

```sh
python3 -I -S -B validation/native-callback-wrapper-stack-20261221/verify_archive.py
```

Reports retain the original absolute workspace and tool paths. To reproduce in
another checkout, create fresh outputs using the commands in the archived
`build/a94-wrapper-proof-evidence-r1/commands.json`, with the locally reproduced
locked compiler paths. Keep the archived receipts unchanged.

The production CI runs
`tests/test_disk_init_callback_dispatch_compiled_stack.py` immediately after
its fresh component build and retains the complete result directory. Creating
this package did not rerun optional tests or alter runtime-bound sources.
