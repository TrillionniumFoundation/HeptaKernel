# Complete ten-component bitmap/time ordinary build

The new bitmap/time catalog completed its first `all` build at source commit
`31da19804b899f26be38c32489e143ed6f6afa77`. The catalog is
`28e8af2a297a6319ac1a1dbf027c85145b828a25`; the builder remains
`9409ff448da41343935c761ab458cefb1dce706a`.

The original build completed at chunk `220183`, exit 0. All **twenty HIA
compiler invocations** returned 0 with empty stderr. Both complete outputs
for each of the ten components equal the catalog's pinned object. The full
report is `13a79ff16389eb80209e471684deed59d199989b`, 63482 bytes.

## Resolved build

| Component, in actual dependency order | Object bytes | HIA text bytes | Metadata bytes |
| --- | ---: | ---: | ---: |
| bitmap-initialize | 3200 | 1731 | 672 |
| find-bit | 6608 | 4432 | 1312 |
| bitmap-empty-full | 2712 | 496 | 1312 |
| bitmap-range-packed | 5160 | 3680 | 672 |
| bitmap-copy-complement-packed | 8248 | 6352 | 992 |
| bitmap-shift-inplace-packed | 11056 | 9540 | 672 |
| bitmap-logic-inplace-words | 5096 | 3596 | 672 |
| time-predicates | 7936 | 3118 | 3552 |
| ns-time-pair | 3968 | 2476 | 672 |
| pit-epoch-elapsed-lower-timespec64 | 3056 | 1540 | 672 |
| Total | 57040 | 36961 | 11200 |

The complete result contains **31 exports, three imports and three external
CALL relocations**. The builder moves `find-bit` before its
`bitmap-empty-full` consumer and resolves `ns-time-pair` before
`pit-epoch-elapsed-lower-timespec64`. Each provider is built once, with the
original two-output reproducibility check.

This is a separate original invocation for the new ten-entry catalog. The
historical eight-component build and the two separate time-unit native runs
retain their own reports and identities. The earlier nine-entry catalog was
checked as data but was never built in one all-nine invocation.

## Inputs and ordinary compiler execution

The ten complete HIA sources, catalog, builder and existing assembler were
whole-read before execution. The assembler is
`56a78bd57f33313b8ecbec3a87cf10794940956f`, 810457 bytes, SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
No bootstrap or compiler rebuild occurred. The original preparation terminal
is `88d90d`, exit 0.

The unchanged builder ran with `--components all` in a fresh source tree
and fresh output directory. The full launch, environment and terminal remain
in `original-execution.json`. Its existing per-child bounds and direct-child
completion handling were unchanged. No GCC, linker, native unit or guest was
invoked. Generated objects remained output data.

Each complete object passed expected size/hash, canonical ELF layout,
metadata and declared relocation checks. Every original source, retained
stdin, compiler stream and object was reread unchanged by the builder.
The original report and build stdout/stderr are retained without
reserialization.

## Full original scene

The complete scene contains **81 regular files / 2056629 bytes**, including
both original compiler copies, all staged sources, preparation, report,
original execution record, ten objects and all twenty stdout/stderr pairs.

`original-scene.tar.gz.base64` is a canonical complete base64 transport.
Its decoded gzip is 402943 bytes, SHA256
`6f29829e860629d47a1af873e005f3e1234674641e8f6ff8051109afff2024dc`.
The decoded tar is 2119680 bytes. Every archived member was compared in full
with the source file, and every original file reread unchanged. Original
file modes are retained; tar uid/gid/mtime are normalized. This is a new
preservation archive, not an archive emitted by the compiler.

The new data-only preservation method completed through the single session
53859: initial chunk `51414d`, final chunk `e47fb1`, exit 0. It independently
joined the complete saved streams, object identities, original terminal,
manifest and source bytes. It executed no compiler or original builder
method. Its exact source, both terminal records, full file inventory and
verification result are included.

## Result scope

This closes the missing complete ordinary-object build for the current
ten-entry bitmap/time inventory. Finite native component results remain
separate. It does not introduce a real clock, scheduler or kernel caller,
boot a guest, validate new runtime behavior, or close a whole-system Linux
gate. Stopped legacy execution paths remain stopped.
