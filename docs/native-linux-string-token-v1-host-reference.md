# Fixed original-C reference for bounded string token operations

## Source preparation status

This fixture prepares an LP64 C reference for the frozen string-token HIA exports. It is source-only: its checker and model selfcheck execute no C compiler, original C function, HIA target, target library or guest. The source publication is HeptaKernel commit 724cabd0fac82ddce130a59295d044612ff9389b. Its 13 files remain byte-for-byte unchanged in this independent input snapshot.

The original is gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Four complete functions are extracted by locked byte offsets from the retained complete lib/string.c: strchr, strnchrnul, strpbrk and strsep. Their extracted files contain exactly the original bytes, including signatures and final newlines. The wrapper includes those files without renaming functions, changing bodies, replacing symbols with macros or substituting libc functions.

The complete include/linux/string.h remains declaration evidence. Its four exact declaration lines appear unchanged in the small explicit string shim. The whole kernel header and whole lib/string.c translation unit are not compiled. The two real consumers remain read-only source evidence.

## Interface and observation

| Export | Physical parameters | Result |
|---|---|---|
| reference_linux_strnchrnul_v1 | root, root_length, raw_value, raw_count | Complete u64 offset or -256 modulo 2^64 |
| reference_linux_strsep_v1 | source, source_length, delimiters, delimiter_length, cursor, cursor_length | Complete token-start offset, UINT64_MAX for NULL, or -256 modulo 2^64 |
| reference_linux_string_token_observations_v1 | None | Actual top-level original entries in low 32 bits; high 32 bits fixed zero |

Each wrapper resets one volatile u32 counter and increments it immediately before its one top-level original call. The getter must follow that wrapper immediately and serially. Admitted zero-count searches and already-NULL cursors each enter the original once. Refused shape or unavailable-required-read paths enter it zero times. There is no WARN counter and no thread-safety claim.

The selector uses the low eight bits of the complete raw u64. The complete count passes through the statically asserted 64-bit size_t type. Actual original return pointers are converted to offsets by subtraction of unsigned 64-bit address integers. This covers count zero with an unused NULL root without undefined subtraction between null or unrelated C pointers.

All complete admitted views remain resident and stable; mutable roots are exclusive. The three strsep roots are physically disjoint. Source and delimiter extents are at most INT64_MAX; the cursor extent is exactly eight bytes. These match the frozen ABI. No 4096-byte truncation, extra NUL requirement or count narrowing is introduced.

## Required-read admission

Shape checks precede every data access. Search rejects an extent above INT64_MAX even when count is zero. Otherwise admission checks only bytes required before the first selector match, first NUL or count exhaustion. An unavailable required byte causes the adapter refusal before the original is called.

For separation, both extents and cursor size are checked before eight little-endian cursor bytes are decoded. NULL admits without source or delimiter access. A non-NULL cursor must have every required source byte available. Each nonzero source byte requires delimiter bytes only through the first match or NUL. An early match needs no later resident terminator. A source NUL needs no delimiter bytes. No mutable byte is written during admission.

Admission computes only whether the original can run within the resident views. It does not supply the successful return, token boundary or source output. The fixed original then runs on the actual caller source and delimiter roots. Their complete final bytes must be observed by the native harness.

## Source writes and cursor conversion

Original strsep mutates the actual source allocation directly. It replaces a matching delimiter with NUL; there is no local source copy and no wrapper-generated source output. Missing-required-read refusals preserve every mutable byte because they occur before the original.

The ABI cursor can be unaligned and contains a relative integer. The wrapper therefore initializes an aligned local char pointer from its eight bytes and passes that pointer's address to the original. It subsequently converts the actual local pointer and actual return pointer to offsets. Non-NULL calls publish the actual resulting cursor in eight little-endian stores, after the original source write.

If the initial cursor is NULL and the original leaves the local cursor NULL, the wrapper performs no cursor stores. This preserves the no-store path and supports a deliberate readonly-cursor raw-ABI probe. If the original changed the local, that actual changed value would be published. The return pointer is converted independently; no expected result is forced. A final-resident-byte match can publish a one-past cursor, whose next required read is refused on a later call.

The reference observes complete final roots, actual returns and top-level entries. It does not claim per-instruction or per-load/store equivalence between the C original, its admission scans and HIA. Extra admission reads and pointer-to-offset conversion are explicit adapter behavior.

## Planned build closure

Exactly eight compiler dependency files are planned: oracle.c, three headers under include/linux and four exact original regions under include/original_regions. The checker resolves every literal include, checks seven directed edges and the complete eight-file set, and binds full bytes, SHA256 and Git blob identities. Complete original parents, consumers and frozen source-only inputs remain evidence rather than undeclared compile inputs.

The fixed GNU11 GCC recipe uses LP64 and unsigned plain char. It disables builtins, inlining, vectorization and loop-pattern substitution, with no system headers or standard libraries. Original symbols remain hidden and bind locally. Only three reference exports may be visible; undefined imports must be absent. Source checks do not claim those ELF properties were measured.

A later authorized build must compile staged oracle.c with the locked flags, retain the actual -MD dependency file, and require its resolved set to equal the eight-file layout. It must verify three dynamic exports and zero undefined imports. Native checks must pair wrappers with getters, retain full roots and guards, and cover zero-count/NULL no-access, early-match and required-read boundaries. Compilation and native observations remain pending.

## Pure checks and scope

The separate host-reference Make file has two Python-only targets. One verifies identities, original extraction, declaration slices, explicit include closure and observation contract. The other compares a Python transcription of admission only with the independent frozen bytes-search/set model over the existing catalog and a small finite boundary grid. It verifies bounded modeled reads and zero admission stores. It does not execute or emulate original C outputs or HIA machine code.

The 13 new fixture files are separate from the unchanged 13 published inputs. Preparation reports and original API/process receipts remain outside the repo. This directory is a fixed-input snapshot with no .git; it is not a clone and changes no Git reference.
