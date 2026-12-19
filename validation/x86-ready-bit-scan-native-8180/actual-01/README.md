# Actual ready bit-scan ordinary scalar unit

## Original result and retained scope

The saved original result is
PASS_FINITE_SCALAR_COMPOSITION_AND_COMPLETE_LINKED_BYTES. The unchanged
[actual-result.json](actual-result.json) has Git blob
409f05dc39ce35463841c4d230a73db87f267ac5, 3,847 bytes and SHA-256
7ed9b8e16c7e5f17c4f6a60a3612d3ef25f61c7d42ead5d5b95e68d67532ff34.

The original operator launched one GCC compile-and-link driver invocation
and one new ordinary scalar unit. The saved compile terminal 38fb25, unit
terminal 03b2bc and postcheck terminal 01cbcb all have exit code 0. The unit's
226-byte stdout records the successful finite result, while compiler stdout,
compiler stderr and unit stderr are empty. These original observations are
preserved in [terminal-records.json](terminal-records.json),
[unit.stdout](unit.stdout) and
[postcheck-terminal.json](postcheck-terminal.json).

| Original result | Count |
| --- | ---: |
| Typed selector calls | 345,052 |
| Selected index, 0 through 63 | 309,663 |
| Idle sentinel, 64 | 2,212 |
| Invalid sentinel, 65 | 33,177 |
| Complete finite ready-bit cycles | 7,100 |
| Case groups | 9 |

The result qualifies the finite ready-selector composition exercised by this
unit. A complete cycle here means the fixture's traversal of set bits in a
scalar mask. It does not mean an operating-system scheduling cycle, task
switch or interrupt/preemption event.

## Exact inputs and provider recovery

All nine staged inputs are recorded in
[preparation.json](preparation.json). The original source_commit field is
retained as repository context; the input binding is each staged file's
whole-byte size, SHA-256 and Git identity.

| Payload | Bytes | Git identity |
| --- | ---: | --- |
| Selector HIA source | 2,291 | e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c |
| Selector object | 3,096 | 00bfb86a8087279d831e8b56691a7f3e401625ca |
| Provider HIA source | 2,118 | e14280f013433cae97b001e80c2accbfbb2a4f32 |
| Provider object | 3,424 | 79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055 |
| Original provider base64 | 4,569 | 37e4758df5f85130aa6261b39fd243eddc9b86e5 |
| C fixture | 9,217 | abb995870b5e89eac8d2bd6033cd601e2129c0b8 |
| Frozen expected recipe | 3,859 | 282f5cf9de8fe28c0cc4ad20b3a9ef988b9236ef |
| Linked executable | 22,144 | 7f2b6c0c900e2cc860ab1174a760773165ddc167 |

The provider object was recovered from the full retained canonical base64.
The independent reader decoded that data, required an exact canonical
roundtrip and compared all 3,424 bytes with the staged provider.o. It also
joined the source and object identities through the saved
[provider-compile-report.json](provider-compile-report.json) and
[provider-canonical-report.json](provider-canonical-report.json). The old
provider compiler or native campaign was not replayed.

The new unit used the existing selector and provider objects. It made zero
new HIA compiler invocations. The original ordinary C build used the saved
GCC 14 driver identity, C11/O2/warning checks, disabled LTO and PIE, no build ID,
and a nonexecutable-stack linker option. Both original launches used clean
environments and 30-second timeout wrappers. The independent reader
reconstructed their full argv and redirections and read the current GCC
driver as data to check its retained identity. One GCC driver invocation
does not assert a separately measured count of the driver's internal
toolchain processes.

The fixture's three parameters and result are u64 in the Linux x86-64 System V
LP64 ABI. Its oracle enumerates circular distances rather than isolating a
bit or calling a bit-scan implementation. The source-only fixture peer was
retained separately under READY 8e9cb9977e8b310ac935745187beb53457f4e9e5 and
peer fce0007b2baaaf76f2b18b932c384815a7c6df20. This archive does not relabel that
earlier source review as a runtime observation.

## Independent result and count audit

The new data-only [independent-review-method.cjs](independent-review-method.cjs)
read all originals and parsed the saved ELF files. It did not run the fixture,
compiler, original Python methods or any provider campaign. Its actual data
terminal 47d692 exited 0; the retained
[independent-review.json](independent-review.json) reports
PASS_SAVED_ORIGINAL_RESULT_TWO_MODULES_AND_ONE_EXACT_RELOCATION.

The reader joined preparation, linked review, original terminal records,
postcheck report identity, all four streams and all nine staged input
identities. It checked the exact canonical stdout bytes and independently
recomputed the nine group counts from their loop arithmetic:

| Group | Finite coverage | Calls |
| --- | --- | ---: |
| Small valid states | All masks and valid cursors, counts 1 through 12 | 90,114 |
| Small invalid cursors | Two invalid cursors per small mask | 16,380 |
| Capacity boundaries | Seven masks at every valid cursor, counts 1 through 64 | 14,560 |
| High-bit rejection | An out-of-width bit for counts 1 through 63 | 2,016 |
| Invalid counts | Five counts, four masks, five cursors | 100 |
| Invalid cursor boundaries | Two cursors, four masks, all 64 valid counts | 512 |
| One-bit and complement states | Every bit at every valid cursor | 178,880 |
| Fixed deterministic samples | 4,096 unsigned-word samples, four checks each | 16,384 |
| Two complete cycles | Every nonzero mask/cursor, counts 1 through 8 | 26,106 |
| Total | | 345,052 |

Closed-form sums determine the fixed groups and 7,100 cycles. An independent
unsigned-word calculation classifies the 4,096 fixed random samples only by
validity and emptiness; it does not invoke or interpret a selector. That
random group contains 4,180 selected, 51 idle and 12,153 invalid cases.
Combining these with the fixed groups reproduces the complete original
309,663 / 2,212 / 33,177 classification.

These are additional data checks of the saved result. The original successful
C invocation remains the behavioral observation; the new count calculation
is not a second native run.

## Complete linked code and the sole relocation

The independent reader parses candidate.o, provider.o and the linked
executable as ELF byte arrays. The candidate has exactly one nonempty
relocation entry, and its symbol-table entry 3 is the undefined global
function native_linux_fls64. The provider has no relocation entries.

The candidate's original text is 1,597 bytes; the provider text is 1,607 bytes.
Together they account for all 3,204 HIA module-text bytes in the saved
executable. The candidate's linked text equals its original text after
exactly the one declared four-byte relocation-slot substitution. All bytes
outside that slot match, and the complete provider text matches unchanged.

| Relocation property | Independently checked value |
| --- | --- |
| Candidate text slot offset | 1,374 |
| Type | 4, R_X86_64_PLT32 |
| Symbol-table index | 3 |
| Addend | -4 |
| Target | native_linux_fls64 |
| Target virtual address | 4,204,228 |
| Signed rel32 displacement | 1,778 |
| Original four slot bytes | 00000000 |
| Linked four slot bytes | f2060000 |
| Actually different candidate byte offsets | 1,374 and 1,375 |

The displacement is computed from target address plus addend minus relocation
place. The reader also decodes the linked displacement and checks that the
call's next instruction address plus that displacement reaches the exact
provider export. The E8 opcode and the rest of the entire candidate text
remain unchanged.

The candidate begins at executable text-section offset 2,544, file offset
6,768, virtual address 4,201,072. The provider begins at text-section offset
4,144, file offset 8,368, virtual address 4,202,672. Their intervening three
bytes are retained as 0f1f00. Both full module spans lie in read/execute file
segments, and the executable's stack program header is nonexecutable.

| Global function | Linked virtual address | Bytes |
| --- | ---: | ---: |
| native_x86_ready_choose_bit_scan | 4,202,600 | 69 |
| native_linux_ffs | 4,204,122 | 53 |
| native_linux_fls | 4,204,175 | 53 |
| native_linux_fls64 | 4,204,228 | 51 |

All four symbol names, global function types, visibilities, sizes and
text-section anchors agree with their original objects. The current unit
exercises the selector's dependency on fls64; retaining the other provider
exports does not itself add new separate behavioral tests of ffs or fls.

The linked ABI section equals the complete candidate metadata followed by the
complete provider metadata: 672 + 992 = 1,664 bytes. Its whole SHA-256 is
c47e6f8e91f4de9706a1f66fa096a2769ddc89831aaf434579f2f376e4d61108,
Git identity f4f0cabc1930450e4b444ac8502796d9d8ada40f. Its flags are 0, so this
is static file-byte evidence. No loaded-memory metadata or runtime memory
snapshot is claimed.

## Full original-file archive and readback

Exactly **22 original files, 88,145 payload bytes**, are preserved by
[original-files-manifest.json](original-files-manifest.json) and the complete
[original-files.tar.gz.base64.txt](original-files.tar.gz.base64.txt) archive.
Nineteen UTF-8 text originals are also published individually. The three
binary members are candidate.o, provider.o and ready-bit-scan-unit.

| Representation | Bytes | SHA-256 | Git identity |
| --- | ---: | --- | --- |
| Published base64 including LF | 31,713 | daf66fb2095c0b0f65cda1fc449fd2b5e192a079e33c67511ede0c675b4decbd | b26c5f62e048d59579a43a67bb9af479a6719c5a |
| Decoded gzip | 23,784 | 69279aa8faa5114f5afb7cfd752d624b62b346d4d8f1d57ef27ca72a8b48205b | aeff22c475cc336253b6defde2f52a0b112ecf8d |
| Decoded USTAR | 112,640 | 87d7d42d3973a8095bd1d1ad53d14ea15d644603693488e3c3bbb42fb061af49 | 9b9d7671850646af1457b7f3bafd5f31bd18577b |

Standard tar and gzip created the archive as data. Original payloads and file
modes are retained; archive owner/group/member timestamps and gzip mtime are
zero for reproducibility. The manifest separately preserves original
filesystem metadata, with nanosecond timestamps and other large integers
encoded as decimal strings.

[verify-archive-method.cjs](verify-archive-method.cjs) read the full base64
file back, enforced canonical encoding, recovered the exact gzip bytes,
decompressed with standard zlib integrity checks and parsed every USTAR
header and payload in memory. It verified all 22 names, order, regular-file
types, modes, checksums, sizes, zero padding and end markers. Every payload
was compared in full with the unchanged original bytes and identities.
The nineteen standalone text copies were rechecked too.

[archive-verification.json](archive-verification.json) records
PASS_ALL_22_ORIGINAL_FILES_IN_COMPLETE_BASE64_GZIP_USTAR. The new data-only
archive terminal 89e00c exited 0 and is saved in
[archive-verification-terminal.json](archive-verification-terminal.json).
Archive creation argv and terminals are retained in
[archive-data-terminals.json](archive-data-terminals.json). All published
immutable Git text blobs, including the complete base64 archive, were read
back and compared in full.

The archive was not extracted or executed. Its complete-group scope is these
22 saved originals, not a host-system or complete compiler/runtime-library
snapshot.

## Stage and qualification limits

The three original Python methods remain unchanged evidence. Their source
was read and archived; none was executed during this review. The frozen
expected recipe also retains its original SOURCE_PREPARED_UNIT_NOT_RUN status
and zero observed calls. The later successful observation resides in the
separate actual-result.json.

The original finite scalar composition succeeded. That does not establish
all 64-bit masks, kernel caller adoption, scheduler integration, interrupt
behavior, preemption, guest boot, a whole-system gate or complete Linux
replacement. No performance comparison is claimed. Saved tool wall-time
fields are preserved verbatim and are not treated as benchmarks.

The earlier stopped ordinary32 loader/owner paths remain stopped. This
review performed zero compiler, fixture, selector, provider-campaign,
old-loader, old-owner or guest invocations. New execution was limited to
data-only Node reads, arithmetic, byte comparisons, and standard tar/gzip
processing.
