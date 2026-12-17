# Initial task owner metadata: original-source compile-only evidence

This batch preserves the already completed local compilation of the unchanged
29,656-byte `src/disk_init_task_owner.hepta`. It is a closed three-export metadata
component. The separate `disk_init_task_owner_start.hepta` coordinator and its
providers are outside this qualification. Their source identities are retained
as context, but this batch does not claim that they were compiled or invoked.

The original receipt is Git blob
`d14416ff0c043df0a1601db5f5aefe31740ab074` (109,944 bytes, SHA-256
`98b8062e34f950e832d4a70c9a0dbed9cf3afd4b88162957221f89e2a2a5c494`).
It remains byte for byte unchanged. This is local compile-only evidence, not a
remote CI receipt or an execution-semantic qualification.

## What actually ran

The frozen owner adapter
`5e14b4b4c5a1c19063eabb8444049dc89f9a91c4` invoked the original released views
compiler twice with an empty `PATH`, passing the same complete original HIA
source on stdin. Both invocations returned zero and produced identical complete
ELF bytes. The compiler binary SHA-256 is
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
One subsequent static linker invocation used the sole original object,
`--no-undefined`, `-Bsymbolic`, a nonexecutable stack, and ELF entry address zero.

The original receipt records exactly two compiler process starts and one linker
process start. It records zero subject entries, native library loads, prelink
entries, provider entries, source-model entries, privileged operations and guest
executions. The independent readback and archive work performed no new compiler,
linker, checker, source-model or subject invocation.

| Original artifact | Bytes | Git blob |
| --- | ---: | --- |
| Unchanged HIA source | 29,656 | `5594894c1e37ddae5c0b8bfe52c1730364e10817` |
| Original object | 24,952 | `96b013b213fa6025342fc13e812d2dcedb22699e` |
| Static analysis ELF | 34,792 | `92742aadca3101b2f8e1a80e8ada1da7bca0b24f` |
| Complete `.text` | 23,076 | `f0473cd617607795278645a3dc393b16437a3212` |
| Complete `.hia.abi` | 992 | `134caaf811ba299c133fcc38682893576f750d1f` |

The original object and analysis ELF have nonexecutable file modes. A binary
identity in this table is content identification; binary bytes are preserved in
the lossless archive rather than represented as a text source file.

## Export and link binding

The independently parsed metadata is `HIALVW01`, version 1, with three complete
320-byte records after its 32-byte header. The result type is `u32`, the contract
field is 1, and no import or relocation is present.

| Export | Parameter type codes | Machine words | Effect mask | Original text offset / size |
| --- | --- | ---: | ---: | --- |
| `native_disk_init_task_owner_preflight` | `[6, 6, 6]` | 6 | 10 | 22,773 / 101 |
| `native_disk_init_task_owner_publish` | `[6, 6, 7]` | 6 | 14 | 22,874 / 101 |
| `native_disk_init_task_owner_retire` | `[6, 6, 7]` | 6 | 14 | 22,975 / 101 |

Type 6 is `readbuf` and type 7 is `mutbuf`; each view occupies two argument
machine words. Effect mask 10 is read/trap, and 14 is read/write/trap. All 81
source calls are local. The metadata call-site count is zero and must not be
mistaken for the source-local call count.

The independent reader rebuilt the complete original object from the fixed ELF
layout, whole text, exact symbol records, complete metadata, string tables and
padding. It compared all bytes. It also bound all three exports in both linked
symbol tables, checked whole `.text` and `.hia.abi` equality, and found no
undefined symbol, relocation, interpreter, dynamic dependency or initialization
hook. It did not execute or disassemble the emitted instructions.

## Inventory and preservation

The original receipt binds 26 source inputs, the complete 43-file compiler
directory, three tools, 80 output artifacts, and all six stdout/stderr files from
the three tool commands. Complete source, compiler and tool snapshots are among
those artifacts. Independent review
`55608ac98c8dabf015d868c257d4c6925f275a08` re-read 152 unique file identities,
compared live inputs with saved snapshots byte for byte, and checked complete
compiler and output directory sets again.

The retained archive contains 105 members, including all 81 original output
files (80 artifacts plus the raw receipt), the original pure preflight, source
adapter history, the independent reader and its original logs. Its ZIP is
6,830,951 bytes with SHA-256
`35e86aa197e10c8926f22dc94dad6f17017ca50c674ad1413562f178e2c354f7`.
The transfer manifest is
`a33261faf3afb50662ffcb827f6af0cac91431b1`; its four JSON parts contain ordered
base64 chunks. Concatenating decoded chunks reconstructs the complete ZIP. Each
chunk and each archive member has an exact byte count, SHA-256 and Git blob
identity. Every member was read back twice and compared with its source file.

Archive member modes are normalized to regular `0600`; original modes and paths
remain in the transfer manifest and original reports. Raw JSON reports retain
their original integer spelling and complete bytes. They were not converted
through JavaScript numeric values or rewritten during packaging.

## Preserved failed preflight and limits

The prior adapter `cba7c5ce02142b07bfa4dfb0a7c620cca5dbb84e` failed a pure source
preflight before any compiler or linker invocation. Its count regex saw 509
named typed values but omitted the one `_ =` unit-discard instruction. The final
adapter changes only that observation regex; the HIA source and ABI are
unchanged. The prior adapter and history remain in the archive. This failure
adds no compiler, linker or subject call to the successful two-plus-one count.

The independent data reader also retained its initial AST-reading error: it
expected a literal dictionary, while the checker stores its frozen inventory as
`json.loads` of a constant string. That reader was corrected to parse the literal
JSON without importing the checker. Its failed data-only attempts and final
successful receipt are separately preserved.

Compilation and byte binding do not establish machine value semantics, stack
composition, real allocation provenance, a trusted owner root, the provider's
conditional publication preconditions, a live PID 1 route, runtime retirement,
MM authority, physical effects or architectural return. This component remains
inactive in this evidence batch. Full Linux acceptance remains **HOLD**.
