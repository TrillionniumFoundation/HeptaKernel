# Original compiler qualification for the bounded VM growth predicate

The frozen `native_linux_may_expand_vm` source was accepted twice by the
unchanged released link-views compiler. Both complete outputs are the same
4,448-byte relocatable ELF object. This is compilation and static file
qualification; the emitted object has not been loaded or called, and no
runtime route is activated by this component.

## Exact source and original invocation

| Item | Git blob | Bytes |
| --- | --- | ---: |
| Original HIA source | `b21c2cdbc7211d5837d206454f5d8c11a96a2adf` | 4,974 |
| Original compile observer | `4c9c16caa292419779b567bfd588154a9f847b0d` | 12,723 |
| Raw original compile report | `194784696809fa8ba7d2df13c9d4362c8e71cc69` | 22,456 |
| Both compiler outputs and retained object | `8045167630280be8937181c37ae669a9b28f1a77` | 4,448 |
| Independent file and observer review | `986a34905a006bda386334085a1921a9c6805a8f` | 36,497 |

The original compiler is 810,457 bytes with SHA-256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The observer binds the existing 43-member released toolchain, its four equal
compiler binaries, the locked seed and successor sources, and the retained
qualification report. It copies the same verified compiler bytes for the two
recorded commands. Each command receives the complete unmodified HIA source
on standard input, with an empty `PATH`, `LC_ALL=C`, and a 120-second timeout.
Both actual commands returned zero and produced empty error streams. There
is no linker or native prelink invocation in this qualification.

The raw report, both binary standard-output streams, both error streams,
the retained object, and all ten input snapshots remain separate original
files. The independent review reread all 15 reported artifacts, the complete
16-file output directory including the report, all 18 reported input paths,
and the entire 43-file toolchain. Accounting for overlapping paths and the
reviewer itself, its final byte-readback inventory contains 77 paths.

## Complete object and interface binding

The source has two functions, 14 blocks, 70 source statements including
terminators, eight internal call sites, and no imports or stores. Its one
public input is a 64-byte read-only record; the public return is `u32`.
The view occupies two machine argument words. This is the released views
profile, with effects `read,trap`.

The independent reviewer reconstructs all 4,448 object bytes: the complete
ELF64 little-endian x86-64 relocatable header, all eight section headers,
both string tables, every symbol and padding byte, all text, and the entire
metadata record. The result has entry zero, no program headers, no imports,
no undefined or weak symbols, no relocation records, and no dynamic section.
The GNU stack note has no executable flag. Both output streams and the saved
object retain mode `0600`.

| Bound object field | Exact observation |
| --- | --- |
| Complete text | 3,339 bytes |
| Text SHA-256 | `b92714aa5a66a32ec565831f5b914103e2564cef5f5ef046a8836a1ea412f4b2` |
| Export | `native_linux_may_expand_vm`, offset 3,278, size 61 |
| Complete metadata | 352 bytes; `HIALVW01`, version 1, one 320-byte record |
| Record | kind 2; arity 1; parameter type `[6]`; result 3; effects 10 |
| Record tail | symbol index 2; external call sites 0; contract 1 |
| Metadata SHA-256 | `d66a4014c3b0957b5a362b1197d27928dde65eab05330fbd460b9cd438b3e392` |

The eight internal HIA call sites are not metadata imports. The object
comparison establishes the complete compiler output and interface binding;
it is not a proof of the emitted instruction semantics or a stack bound.

## Review and evidence preservation

The observer selects eight complete definitions and four constants from the
fixed prior compiler observer, then ten complete definitions and seven
constants from the fixed frame observer. The reviewer inspected these AST
selections as data without importing, compiling, or executing the candidate
observer. The selected original observation routines remain unchanged. The
only process-invocation routine used by the observer is the fixed compiler
call, reached exactly twice. Final input, snapshot, command-stream and
directory checks remain in place. The final report write and full-byte
readback are protected by failure cleanup that removes an unverified PASS
receipt before secondary inventory handling.

The separate source-model qualification remains attributed to its original
2,444 model calls, source model report
`90d0ce1f13d3ec6821f43f80fae10208aa6e56e5`, and independent source/trace review
`948afa60fb8b21b2152ab1f1713d1aa4e5848d93`. This compile review bound that
evidence and reread its complete compressed and decoded trace. It did not
rerun the source model or replace the earlier independent semantic review.

The delivery archive uses content-addressed, nonexecutable regular members
and a custody table mapping every original path and mode to its complete
bytes. Original JSON reports are preserved verbatim, including full-width
integers. The archive is split into ordered base64 transport parts, with
full-part and reconstructed-member readback recorded separately. A computed
Git blob identity for a binary member describes those bytes; the archive
parts are its retained transport, without implying that the binary member
was separately published as a repository file.

This qualification executes zero emitted subjects, providers, libraries,
native prelink entries, or guests. It establishes no authenticated task/MM
owner, actual mapping operation, live resource-limit update, diagnostic
once-state, or active syscall route. Full Linux acceptance remains **HOLD**.
