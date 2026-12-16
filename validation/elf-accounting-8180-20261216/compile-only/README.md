# Fixed disk-init ELF accounting: original compilation

The exact source `src/disk_init_elf_accounting.hepta` (32,146 bytes,
SHA256 `4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543`)
passed the frozen author check and actual local compile-only qualification.
The input image first passes the retained ELF admission and fixed ET_EXEC
layout checks; its 48-byte output then separates file-backed data accounting,
memory extent and page-aligned initial brk. All refusal paths precede record
publication. This source does not own a process or change its current break.

The restored released views compiler is 810,457 bytes,
SHA256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
Two empty-PATH compilations emitted the same complete 25784-byte
original object, SHA256 `6fba4cb1ed5bdc1512d736d2be8d05ba961c91b5041e8922f4abb12a0e2ba689`.
A static linker produced an analysis ELF with entry zero. All 24676
text bytes and all 352 HIALVW01 ABI bytes remained identical after linking.
The borrowed-view parameters are [6,7], result u32, effects read/write/trap
(14), contract 1, with four register words. There are no external imports or
relocations. The source has 56 local calls; metadata external-call count zero
does not mean the source has no internal calls.

The retained local report binds 20 source inputs, 43 compiler-directory files,
three tool identities and 74 saved artifacts. The parent integrator
independently reread every source, compiler, tool, snapshot and artifact
identity, compared complete directory membership and compared both original
compiler streams with the original object. Local artifact permissions and
paths are recorded as observed; this does not recreate the former CI host.

The exact helper blob a4b39f11ae2845de912aea7662f27da2fa59c93d and workflow
SHA256 16b0a5ba315b20ccb7a8a67bf23fbdb39aa476804832db1e3068865f69bb2d7c
passed independent source review. Eight workflow shell blocks passed bash
syntax checks, both embedded Python programs parsed, and both event filters
cover the complete 20-file source set. The workflow reproduces the released
producer locks and requires an exact clean source commit plus complete input
and artifact reread before its final CI receipt. This commit introduces that
workflow; a future CI receipt must identify this exact commit separately.

No component entry, native prelink entry, subject library, guest or privileged
return was executed by this qualification. Compiler and linker processes did
run. The object and analysis ELF have nonexecutable file modes. This result
qualifies compilation, the complete original object layout and static byte
binding. Runtime borrowed-memory residency, exclusive ownership, effects,
outer stack budget, syscall integration and full Linux acceptance remain
unqualified.
