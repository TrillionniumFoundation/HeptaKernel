# GNU Binutils 2.44: synthetic STT_FILE evidence

## Result and scope

Read-only upstream source review. Source retrieval used HTTPS GET, Base64 decoding, streaming tar-member reads in memory and hashes. No compiler, ld, readelf, native subject, QEMU or guest was run; no project or Git ref was changed. This file is the only saved evidence. No unrun variant is certified.

The reviewed source supports accepting exactly the observed hardware tuple, count 1:

`("boot-pmm-bitmap-hw.o", st_info=4, st_other=0, st_shndx=65521, st_value=0, st_size=0)`.

For the already-produced hw ELF, the named-tuple multiset must equal the expected multiset plus precisely that tuple. Preserve every expected tuple and every multiplicity check. Do not generalize this to arbitrary FILE symbols or basenames.

## Exact source and release identity

Official archive: https://ftp.gnu.org/gnu/binutils/binutils-2.44.tar.xz

Selected member: binutils-2.44/bfd/elflink.c

Immutable release-commit source, transferred as Base64:
https://gnu.googlesource.com/binutils-gdb/+/815d9a14cbbb3b81843f7566222c87fb22e7255d/bfd/elflink.c?format=TEXT

Source view:
https://gnu.googlesource.com/binutils-gdb/+/815d9a14cbbb3b81843f7566222c87fb22e7255d/bfd/elflink.c#11313

Both the official archive member and the decoded immutable-commit source were actually read during this review. Each yielded:

- Bytes: 464397
- SHA-256: 87ef830355f1efc91971e17006659bb3001db523ce26ee9fcc6b6be3d4078bb5
- Git blob SHA-1 (computed using the Git blob header): 91c77c211ef065a77883004eb696adacd92a00be

The official archive's bfd/version.m4 was also read: BFD_VERSION is 2.44. Its member is 33 bytes, SHA-256 d36b6587ec056c97389cd45a94fc44d32ebd98ad867c08be28dc748ad797cd14. The archive itself was not saved, completely hashed or signature-verified. Equal member hashes establish the reviewed source content, not the installed ld binary's build provenance.

Release tag page, actually opened:
https://gnu.googlesource.com/binutils-gdb/+/refs/tags/binutils-2_44

The page supplies this mapping (factual transcription, no tag-signature verification):

- Tag: refs/tags/binutils-2_44
- Annotated tag object: d44662f7351c9b4bfe42ccbf0b673a9f2e7b51ae
- Tagger: Nick Clifton; tag time: Sun Feb 02 12:25:44 2025 +0000
- Tag message: “Official GNU Binutils 2.44 release”
- Object and commit: 815d9a14cbbb3b81843f7566222c87fb22e7255d
- Commit time: Sun Feb 02 11:50:17 2025 +0000
- Root tree: 07bfde506af91fb58aa538e06db5446beccfb73e

## Minimal raw excerpt

Non-contiguous original lines of bfd/elflink.c, retaining original source line numbers. Only 24 whitespace-delimited code words are quoted.

```text
11333:   bool have_file_sym = false;
11489:       if (!have_file_sym)
11500: 	  memset (&osym, 0, sizeof (osym));
11501: 	  osym.st_info = ELF_ST_INFO (STB_LOCAL, STT_FILE);
11502: 	  osym.st_shndx = SHN_ABS;
11506: 	    filename = lbasename (bfd_get_filename (input_bfd));
```

## Conditions, by original source range

- 11313-11355: elf_link_input_bfd starts fresh per input BFD. Dynamic objects return before this local-symbol path; ordinary ELF inputs identify locals using symtab sh_info.
- 11429-11478: prior filters skip undefined and SECTION symbols, strip_all/discard_all, discarded output sections, strip_some exclusions and selected local labels. A triggering local need not have a nonempty name.
- 11480-11509: a retained FILE encountered first sets the marker state. Existing LTO FILE entries are discarded. Without an earlier marker, the linker creates a zero-initialized local absolute FILE symbol before the triggering local, using the input filename's basename for ordinary input and no name for LTO output. The state then suppresses further synthetic markers through this branch for that input. Debug-info absence is the motivation, not a condition tested here.
- 10280-10287: a backend output hook can intervene. 10323-10334 excludes FILE from unique-symbol renaming. 10362-10387 stores the name and symbol; 10429-10438 assigns final string-table offsets. This does not justify a fixed numeric st_name offset.
- 11151-11172: a separate path can add an unnamed FILE marker before converted/linker-defined locals. That is outside this named-tuple exception.

## Relation to the actual artifact and limits

Artifact/input facts below were supplied by the parent, not independently re-parsed by this agent: the already-linked hw ELF preserves all 492 expected named tuples; its sole extra named tuple is the one above, count 1; all 26 inputs have zero STT_FILE including unnamed entries; each of five boot objects has 465 named locals and the other 21 objects have none. The reviewed source explains the observed difference. The other four variants remain unexecuted here.

The per-input rule is not a universal one-marker-per-link guarantee. Another input with eligible locals, a changed basename, LTO, symbol-discard options, or backend hooks may change the result. The loop is sequential: a FILE encountered later cannot cancel an earlier synthetic marker. For this artifact, match the fixed basename plus all five numeric fields and exact count 1. This narrow check makes no claim about unnamed entries, section/segment content, relocation correctness or execution.

## Primary ABI references

https://gabi.xinuos.com/elf/05-symtab.html , Sections 5.1-5.4: STB_LOCAL=0, STT_FILE=4, the st_info encoding, STV_DEFAULT=0, and the local/absolute role of FILE.

https://gabi.xinuos.com/elf/03-sheader.html , Section 3.1: SHN_ABS=0xfff1 (65521).

The exact zero value, size and st_other here come from GNU's initialization; the ABI does not require every FILE symbol to match this entire tuple.

Historical upstream purpose, actually read, used only as corroboration:
https://sourceware.org/legacy-ml/binutils/2012-06/msg00016.html

All precise conditions above come from the identified 2.44 source, not from that older patch.
