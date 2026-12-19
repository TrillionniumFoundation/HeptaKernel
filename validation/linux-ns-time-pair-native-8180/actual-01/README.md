# Actual ns time pair ordinary C unit: retained original evidence

## Observed result

The saved original run passed the finite ordinary C arithmetic unit and its
complete linked-byte check. The authoritative original report is
[actual-result.json](actual-result.json), retained unchanged as Git blob
3e2cbac17238defde49c0ba6d88a838451579d7a, 4,236 bytes, SHA-256
19de17f16739c3e2a98b91581514ae825dca9ac24cdb5310cd47cfb75b499b91.

The original operator launched one GCC compile-and-link driver invocation and
one new unit invocation. Their saved terminal records have exit code 0 and
chunks 96060b and 81878c. The postcheck terminal, chunk 01537f, also has exit
code 0 and binds the complete original report identity. The unit's saved
264-byte stdout is exactly the previously frozen expected line; compiler
stdout, compiler stderr and unit stderr are empty. See
[terminal-records.json](terminal-records.json),
[postcheck-terminal.json](postcheck-terminal.json) and
[unit.stdout](unit.stdout).

The successful finite result contains:

| Measurement | Saved result |
| --- | ---: |
| Input-vector entries, with duplicates retained | 2,607 |
| Typed target calls | 312,840 |
| Short-view calls, lengths 0 through 15 | 250,272 |
| Sufficient-view calls, lengths 16, 17, 31 and 64 | 62,568 |
| Calls per export | 156,420 |
| Pre-call oracle sanity checks | 12 |
| Logical allocation bytes compared across all calls | 42,233,400 |

The last row is 312,840 calls times 135 checked bytes per call. It is aggregate
equality coverage, not a claim of that much simultaneously resident memory.
These figures are connected to the unchanged fixture source, the saved
stdout and the original terminal results; they are not a new execution by the
archival reviewer.

## Bound source and build inputs

The four staged inputs are the reviewed C fixture, the existing HIA object,
the HIA source and the frozen expected recipe. Their full sizes, SHA-256 and
Git identities are retained in [preparation.json](preparation.json) and were
independently recomputed. The saved source_commit field is the original
preparation's repository context; the explicit whole-byte identities bind
each staged input.

| Payload | Bytes | Git identity |
| --- | ---: | --- |
| HIA source | 3,657 | e43b9d61a39a7d3c27772270493eeedefb920d49 |
| C fixture | 17,682 | f9c53de67352dc1f6d81c7c006ed740656727ac7 |
| Original HIA object | 3,968 | e34be1f63e9d662bcd92c354c760db0689ce061f |
| Frozen recipe | 8,758 | 8a0a57d38364d6da7357a6bcc52b8c88fe3e392b |
| Original linked executable | 21,232 | faaa0b014f87be77324481173a533c516d77b8ac |

The original GCC driver was /usr/bin/x86_64-linux-gnu-gcc-14, with 1,162,264
bytes, Git identity 64bfade7b0b4c125a28c6a56b8c5acd951304923 and SHA-256
a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f.
The independent reviewer read that file as data and confirmed the same
identity. No compiler discovery or compiler invocation was performed by the
reviewer.

The saved compiler argv uses C11, O2, warning-as-error checks, the explicit
signed __int128 extension in the fixture, disabled LTO and PIE, no build ID,
and a nonexecutable-stack linker option. The original compile and unit launch
records use clean environments and 30-second and 20-second timeout wrappers.
The review reconstructed the argv and shell redirections exactly from the
preparation record. One GCC driver invocation does not claim that the
driver's internal toolchain subprocesses were independently counted.

No new HIA compiler invocation occurred in this ordinary C unit task; it used
the separately compiled existing object. The earlier HIA compilation result
and this later ordinary invocation remain distinct evidence stages.

## Independent complete linked-byte check

The independent reviewer used a new Node data reader,
[independent-review-method.cjs](independent-review-method.cjs), without
importing or running any saved Python method, compiler or executable. Its
actual terminal is retained in
[independent-review-terminal.json](independent-review-terminal.json), chunk
c4b0bb, exit code 0. The resulting
[independent-review.json](independent-review.json) reports
PASS_SAVED_ORIGINAL_RESULT_AND_COMPLETE_LINKED_BYTES.

The reader independently parsed both ELF files as bytes and established all
of the following:

- The original 2,476-byte HIA text appears exactly once, byte-for-byte, in the
  executable's text section. Its offset within that section is 2,816, its
  executable file offset is 7,040 and its virtual address is 4,201,344.
- The complete 672-byte HIA ABI section in the executable equals the original
  object's section. This linked metadata section has flags 0, so this is
  static file preservation; no claim is made that it is a loaded memory
  mapping.
- Both original and linked global function symbols have the expected names,
  type, visibility, text-section relationship and 71-byte size. The linked
  timespec export is at virtual address 4,203,678; the linked old-timeval
  export is at 4,203,749.
- The original object has no relocation entries. The preserved HIA text lies
  within one read/execute file segment and the executable's stack program
  header is nonexecutable.
- All four staged inputs, the original executable and the current GCC driver
  bytes agree with the identities retained by the original operator.

| Whole target section | Bytes | SHA-256 | Git identity |
| --- | ---: | --- | --- |
| HIA text | 2,476 | 49ffb7525f1b868cfa55a814bc6882aad95e69f07a6c1f356609cdffed545179 | 2646b2b85334c05bc1540c38b26e1ac86781d3ee |
| HIA ABI metadata | 672 | 579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22 | a66b14c3c955e3ccc75d9468ba04e13068a8fb63 |

The reviewer also joined every original report identity, both original
foreground terminals, the postcheck's complete report identity, every saved
stream, and the frozen recipe's exact stdout. A second agent independently
read the metadata and recomputed the report/preparation/terminal/stdout
identity relationships without finding an inconsistency.

The evidence is the persisted original terminal record and its saved files.
The independent reviewer did not repeat the compiler or the unit to produce
a new result. Tool wall-time fields are retained verbatim and are not used
as a performance measurement.

## Complete original-file archive

The original group contains exactly **17 files and 80,648 payload bytes**.
The complete group is preserved in
[original-files.tar.gz.base64.txt](original-files.tar.gz.base64.txt). Fifteen
UTF-8 text files are also published individually in this directory. The two
binary members, candidate.o and ns-time-unit, are retained in full inside the
archive.

[original-files-manifest.json](original-files-manifest.json) records every
member's full size, SHA-256, Git identity, original mode and stable filesystem
identity. Large stat integers, including nanosecond timestamps, are stored as
decimal strings without floating-point rounding.

| Archive representation | Bytes | SHA-256 | Git identity |
| --- | ---: | --- | --- |
| Published base64 text, including final LF | 31,389 | b20eb3a992982be2c4a42ea0a44e7755ace4b1760fa7a2825e62978be3142f58 | 31f23546915391acad7e908aa40f466692fc0adb |
| Decoded gzip | 23,539 | 063bc024cfcc5191e877d8552f75afd43d5c6b562d8346d1b33f94b46c400dbb | de1cd55afbe82e0dbcbbee2fa2d07934f3f5ba4a |
| Decoded tar | 102,400 | 9356648eb517cb49752c4c5ac502134880b7f29d6d552050c65e1d71ea04a10e | 1d38124ca9d37cdb143ec885f629ba899133b124 |

Standard tar and gzip created the data archive. Member payloads and original
file modes are preserved. For reproducible archive metadata, tar owner,
group and member mtime are zero; gzip omits the original name and has a zero
mtime. Original filesystem metadata remains in the separate manifest. The
archive includes the original executable's 0755 mode, but neither extraction
nor execution took place during review.

The new [verify-archive-method.cjs](verify-archive-method.cjs) read the entire
published base64 text back, required canonical encoding, recovered the exact
gzip bytes, decompressed them with standard zlib integrity checks and parsed
the complete USTAR stream in memory. It verified all 17 names in order,
regular-file types, modes, checksums, sizes, padding and end markers. Every
payload was compared in full with its original bytes and whole identities.
The original files and the fifteen standalone text copies were rechecked
afterward.

[archive-verification.json](archive-verification.json) records
PASS_ALL_17_ORIGINAL_FILES_IN_COMPLETE_BASE64_GZIP_USTAR. Its saved actual
data-reader terminal is chunk 6061a8, exit code 0, in
[archive-verification-terminal.json](archive-verification-terminal.json).
The archive creation argv and terminals are preserved in
[archive-data-terminals.json](archive-data-terminals.json). Complete immutable
Git readbacks also matched all published text bytes, including the base64
archive.

The archive is the complete requested 17-file group. It is not a snapshot of
the operating system, GCC's internal tools or the C runtime libraries. Their
absence does not expand the meaning of the recorded finite component result.

## Preserved stage boundaries

The three original Python data-method sources are preserved as original
evidence. They were only read, hashed and archived in this review. They were
not rerun: their original operations create fresh files, and repeating them
would not recreate the original terminal observations.

The earlier expected-recipe.json remains unchanged with SOURCE_ONLY_NOT_RUN.
That is its original declarative source-stage status. The later actual result
is recorded separately in actual-result.json; rewriting the original recipe
to look like an observed run would lose the stage distinction.

The original fixture checks typed u32 returns, signed64 time normalization,
the two little-endian result fields, short views, unused capacity and full
allocated canaries for this finite set. Its oracle is independent signed128
floor division. The successful unit result does not prove all 2^64 inputs,
actual kernel caller adoption, the entire Linux time subsystem, a whole-system
gate, guest boot or complete kernel replacement.

No runtime memory snapshot was taken. The linked-byte evidence concerns the
saved executable file, and the ordinary unit's behavior concerns its saved
successful run. The earlier stopped ordinary32 loading and owner path stays
stopped.

This archival reviewer made zero compiler, fixture, target, old-loader,
old-owner or guest invocations. The only new executions in this review were
data-only Node readers and standard tar/gzip data processing.
