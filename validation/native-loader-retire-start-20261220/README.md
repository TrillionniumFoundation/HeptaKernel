# Loader-retirement start: actual source and native stack results

The additive source candidate was built at clean commit
`25f838e2dc0d9769f4ec52f8a6df1f98e68f7ef3`, based on published
`600e75b451f0a29279143f4bda96df16bdc6d5cd`. The five source files add one HIA
owner, its versioned ABI, standalone builder, source controls and documentation.
They change no existing terminal, runtime102/default source or compiler lock.

## Actual checks

| Check | Observed result |
| --- | --- |
| Clean-source complete native build | PASS, exit 0, 9.872 s |
| Separate saved-artifact readback | PASS, exit 0, 2.714 s; no new native calls or compilations |
| Complete source controls | PASS, all 14 tests, exit 0, 2.559 s total command time |
| Empty-PATH native compiler runs | Six: two identical builds each of original retirement, wrapper and pure geometry fixture |
| Pure numerical native predicate | 734 actual calls; every result equals the independent integer-interval oracle |
| Original internal native text | All 23,923 bytes and 17 function entries preserved in the wrapper at byte offset 701 |
| Original standalone stack | `C = 8,152`; `3 * (C + 8) + 4096 = 28,576` bytes, 18 reachable native functions |
| Wrapper standalone stack | `C = 9,032`; required 31,216 of fixed 65,536 bytes, 21 reachable native functions |
| Privileged original and wrapper host entries | Zero |
| Guest executions and runtime qualification | Zero; runtime qualification remains false |

The exact compiler SHA-256 is
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.
The unchanged kernel lock and qualification directory were revalidated. The
new complete HIA source is 46,906 bytes with SHA-256
`46e61ed9eb21594736d34e361ca49a912602e4c6a940256d322956e603a7c968`.
The new renamed object is 26,312 bytes with SHA-256
`7e9446f3819d30952767cae6840bbe845b171cdfb19e47544ae2ef2c56a3d20f`.

The original three-argument public shim and candidate four-argument shim
differ. The proof covers the complete original internal text before its public
shim; it does not claim identical whole objects. The complete native call graphs
and stack details are retained, not replaced with these summary numbers.

## Complete evidence

`complete-local-evidence.tar.gz` retains all 118 files of the formal build,
readback and controls run, including all 58 source-input copies, every compile
output and command receipt, all three raw/renamed objects, the pure shared
library, every geometry input/result and the complete build report. It also
retains all ten files of the earlier distinct precommit probe.

There are 128 members and 1,328,773 uncompressed file bytes. Every member was
read back and byte-compared with its original file. The 229,018-byte archive's
SHA-256 is
`b93d0e75a050163db9c85dfbffe055b4a14a78556623cda095f6753e86649eab`.
`manifest.json` lists every member identity and keeps actual original command
paths and source identities. The earlier probe compiled twice, so the archive
records eight compiler invocations in total; its earlier full-text comparison
remains false because the public shim changed. No old receipt was relabeled.

Reproduce the formal commands using
[the source guide](../../docs/native-disk-init-loader-retire-start.md).
The source/ABI checks and standalone stack result do not supply the missing
runtime103 final-image argument/storage/order binding, four complete runtime
stack proofs or actual privileged guest behavior. They do not activate the
owner-v2 physical workspace. Full Linux acceptance remains **HOLD**.

Observation refusal precedes caller-root memory operations, not ordinary
native call-frame stores or compiler stack spills. The unchanged stack analyzer
separately accounts for those native stack operations.
