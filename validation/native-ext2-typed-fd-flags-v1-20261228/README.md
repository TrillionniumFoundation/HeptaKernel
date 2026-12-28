# Typed ext2 descriptor flags: selected native qualification

The ordinary HIA typed-FD owner now supports `F_SETFD` while retaining
`F_GETFD` and the complete parent descriptor dispatch. The selected campaign
executes 941 HIA subject calls and independently replays all 941 saved records.
The tested domains contain eight descriptors and eight open-file descriptions,
with resident, ext2-directory and ext2-regular typed bindings.

The implementation, exact source inverse and direct reproduction commands are
documented in [the implementation guide](../../docs/native-ext2-typed-fd-flags-v1.md).
The machine-readable result is [receipt.json](receipt.json).

## Selected results

| Stage | Observed result |
| --- | --- |
| Complete graph | 7 HIA objects, 11 exports, 18 ABI records, 7 relocations |
| Native compilation | 15 compiler processes and 1 native ABI-gate call |
| Complete export stack analysis | All 11 exports PASS; maximum 65,152 / 65,536 bytes |
| Primary native campaign | 509 calls: 398 isolated and 111 retained calls across three actual ext2 flows |
| Independent native campaign | 432 attempted and 432 guarded completed calls, using its own descriptor laws |
| Primary saved replay | All 509 records PASS; zero new subject calls or loads |
| Independent saved replay | All 432 records PASS; zero new subject calls or loads |
| Selected subject-library loads | Two, each through the unchanged sealed-memfd loader |
| Host Linux reference | 25 separately attributed raw syscalls on kernel `6.18.64` |
| Loader substitution controls | Six substitutions rejected |
| Runtime audit controls | Three forbidden execution paths rejected |
| Saved-observation controls | Five altered observations rejected |

Replay records and Linux-reference calls are kept separate from the 941 HIA
execution count. The Linux source baseline was not booted for this host
campaign. The saved-observation controls alter retained observations; their
compiled-semantic-control count is zero.

The primary campaign checks complete guarded allocations and the complete
loaded text before and after every call. Retained flows initialize and open
real fixture files, then exercise flags, aliases, reads, seeks, replacement,
closure and reuse at 1,024-, 2,048- and 4,096-byte ext2 block sizes. The
independent campaign covers all descriptor slots, every argument bit,
normalization, operation commutativity, idempotence, maximal generation values
and refusal precedence. Its expected transitions do not call the primary
candidate-model oracle.

## Complete retained observations

[selected-native-evidence.tar.xz](selected-native-evidence.tar.xz) contains
2,753 files with a total uncompressed payload of 46,533,149 bytes. Its
4,253,664 bytes have SHA-256:

```text
b56619bd5997dc7131146cc27b51f099314b9f565542724be93760bc437995d2
```

[manifest.json](manifest.json) records the size, mode, SHA-256 and Git blob
identity of every member. Packaging read every member back and compared it
with the frozen input. The archive retains the complete graph, all compiled
objects and linked text, original qualified compiler files and receipts,
complete source inputs, native journals and compressed full-allocation blobs,
both saved replays, loader/runtime controls, decoder executable and terminal
stage logs. Archive member names preserve the original canonical paths.
Automatic relocated replay is not claimed; the implementation guide provides
fresh-build commands for a new checkout and private work directory.

The source/model/loader controls also passed on the persistent desktop using
Python 3.12.3 and kernel `7.0.0-56-generic`. Their small retained archive is
included as secondary runtime evidence and contains zero HIA subject calls.
The selected native campaigns use Python 3.13.5 on the primary host.

## Provenance and integration

The source was selected from candidate commit
`10622d057fc22346d41f0e6c835231f8062c9fe8` onto base
`ebcc2609b97cb47d3caec92cb2094024c9a614d0`. The three changed complete functions
reverse exactly to their retained parent; all other 125 functions remain
byte-identical. The sealed loader source itself remains unchanged. The new
runner validates its context-manager wrapper and generator identities and
selects the subprocess backend admitted by that loader's original audit hook.

The primary execution environment was replaced during earlier work. This
receipt selects only the newly completed post-recovery runs. The interrupted
earlier final native and independent outcomes remain unknown and contribute
no calls or replay credit to this result.

This increment qualifies exclusive ordinary host calls. Default-runtime
adoption, actual CPL3 integration and exec-after-setting effects require their
own compositions. Repository-wide Linux acceptance remains `HOLD`, and
`full_rewrite_complete` remains false.
