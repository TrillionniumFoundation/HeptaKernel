# First complete six-component scalar library build

The current six-entry scalar catalog `f5393d7edcb5149192b02585e1193f8de0feb0ff`
completed one fresh `all` build at source commit
`ac7017fac21ab15486791cf0c24347be614622e2`. The original terminal is
`ada658`, exit 0. All twelve HIA compiler invocations returned 0 with empty
stderr, and both complete outputs for every component equal its pinned catalog
object. The build report is `fe92012b4ba8599dd7e9491c016923854d81286c`.

This is the first combined six-entry build. Earlier selected three- and
five-entry build observations retain their original identities and scopes.
No original historical build or unit job was replayed.

## Result

| Resolved component | Object bytes | HIA text bytes | Metadata bytes |
| --- | ---: | ---: | ---: |
| generic-qualified | 4264 | 3137 | 352 |
| bit-scan | 3424 | 1607 | 992 |
| reciprocal | 3320 | 1822 | 672 |
| swab | 2896 | 1460 | 672 |
| int-pow | 2072 | 988 | 352 |
| ready-bit-scan | 3096 | 1597 | 672 |
| Total | 19072 | 10611 | 3712 |

The result has ten exports, one import and one external CALL relocation.
The ready selector resolves `native_linux_fls64` to the declared
`bit-scan` provider. The complete catalog dependency graph, every source
identity, complete canonical ELF layout, symbol tables, metadata, and
relocation bytes were checked by the unchanged ordinary library builder.
Provider selection contributes each component once.

## Fixed inputs and original execution

The builder is `9409ff448da41343935c761ab458cefb1dce706a`.
The existing HIA assembler is `56a78bd57f33313b8ecbec3a87cf10794940956f`,
810457 bytes, SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The six complete HIA sources, builder, catalog and compiler were read and
bound before execution. A fresh source tree and output directory were used.
The full launch command and original terminal are in
`original-execution.json`; the complete builder report is retained without
reserialization.

The builder invoked only that assembler twice per component. Its existing
120-second per-child timeout, CPU/address-space/file-size bounds and
direct-child completion handling were unchanged. It ran no GCC, linker,
native unit, guest or bootstrap. Each original compiler stdout, stderr and
retained stdin is preserved.

## Complete original-file preservation

The original scene contains 53 regular files totaling 1813264 bytes,
including the input and staged compiler copies, all source-tree files,
preparation, original terminal, report, six objects, twelve complete
compiler stdout/stderr pairs and original build stdout/stderr.

`original-scene.tar.gz.base64` carries the complete scene as canonical
base64 plus one newline. Its decoded gzip is 370083 bytes, SHA256
`b9e0db11d82844075aacc6867ba5e318c80b73a9003a792a9dbb3ceb23ff2097`.
The full 1853440-byte tar was read back, every member compared byte for byte
with its original, and all originals reread unchanged. The tar records
original file modes while normalizing mtime, uid and gid; it is a new
preservation archive, not an original tool-produced archive.

The separate data-only preservation method returned exit 0, chunk
`0ec873`. It rechecked all complete object/stream/input identities and
counts without invoking the compiler or replaying the builder. Its source,
full terminal and file inventory are retained. The saved build outputs
were also transferred in full and verified by their SHA256 and Git identities.

## Acceptance boundary

This establishes reproducible ordinary objects for the complete current
six-component catalog. The existing finite native results for individual
components remain separate. No new runtime test, real scheduler execution,
kernel-caller adoption, boot or whole-Linux gate is credited. The stopped
ordinary32 and other stopped execution paths remain stopped.
