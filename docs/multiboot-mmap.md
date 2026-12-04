# Native HIA Multiboot memory-map record canonicalization

`src/multiboot_mmap.hepta` validates and converts a bounded raw Multiboot map
stream into the canonical 24-byte records accepted by the HIA E820 validator
and multi-arena initializer. Record-size parsing, record boundaries, legacy
attribute synthesis and the output copy are performed by native HIA code.

The raw stream consists of a little-endian `u32` body size followed by that
many body bytes. This component supports 20-byte and 24-byte bodies, matching
the existing repository's loader transport policy. A 20-byte body contains
base `u64`, byte length `u64`, and type `u32`; its canonical record appends an
enabled attribute word of `1`. A 24-byte body already includes the attribute
word, which is preserved exactly. Record order, base, length and type bits
are also preserved exactly. No rows are silently dropped or reordered.

This operation validates the wire structure. It does not admit physical memory
or reinterpret firmware types. Zero lengths, overflowing physical extents,
unknown types, disabled rows and nonvolatile attributes pass through without
modification; the downstream native admission and discovery components apply
their documented geometry and memory policy.

## ABI

The entry is `multiboot_mmap(request:readbuf, reply:mutbuf, output:mutbuf) -> u32`,
exported as native `f0` with the normal six pointer/length arguments. Buffers
must be disjoint; the request must remain immutable and output storage must
be exclusively owned during the call.

The request consists of four little-endian `u64` words followed by the exact
raw map stream:

| Offset | Field | Accepted values |
| --- | --- | --- |
| 0 | Version | 1 |
| 8 | Operation | 0 to measure, 1 to canonicalize |
| 16 | Raw byte count | 0–3,584, equal to the remaining request length |
| 24 | Reserved | Zero |

The stream contains at most 128 complete records. Empty input is a valid empty
canonical table. The maximum raw size is 128 records with 24-byte bodies and
their four-byte prefixes. The maximum canonical table is 3,072 bytes.

The reply is exactly 24 bytes, containing three `u64` values: `(status,
required_output_bytes, record_count)`. The returned `u32` equals the status.
The measure operation returns the exact canonical extent without reading or
writing output storage. Canonicalization requires an output length equal to
that extent, including zero for an empty table.

| Status | Meaning | Output effect |
| --- | --- | --- |
| 0 | Measurement or canonicalization succeeded | Measurement leaves output untouched; canonicalization writes exactly the measured table |
| 1 | Reply length is not 24 | Reply and output untouched |
| 2 | Invalid request header, operation or exact raw extent | Output untouched |
| 3 | Truncated size/body, unsupported body width, trailing fragment, or more than 128 rows | Output untouched |
| 4 | Canonicalization output length is not exact | Output untouched; reply includes required size and count |

Other failure replies contain zero size and count. The first pass checks every
record and the final end of the stream before any output byte is written. Only
then does the second pass perform the conversion. A malformed final record
cannot cause the valid prefix to be partially copied.

## Native acceptance

```sh
make test-multiboot-mmap HEPTA_COMPILER=/absolute/path/to/native-compiler
```

The independent oracle consumes the stream with Python's byte-stream reader
and constructs the expected canonical records. Tests cover every truncation
of a mixed-width stream, unsupported widths, 128/129 rows, exact request and
output sizes, empty inputs, extended attribute preservation, and 2,048 seeded
random streams. Every byte of the output and request guards is compared.

Guarded child-process runs exercise exact mapping starts and ends, inaccessible
zero-length pointers, read-only requests and every output that must remain
unchanged. Canonical results are then passed to the original native HIA
initializer, including cases whose correct conversion must subsequently be
rejected by its physical-geometry policy.

Four separately compiled negative controls must be detected: disabling legacy
rows, replacing extended attributes with the legacy value, accepting a valid
prefix while ignoring a malformed late record, and erasing record bodies.
The suite checks byte-identical native object/shared-library text, absence of
undefined symbols and two identical native compiler runs with an empty `PATH`.
The report is `build/multiboot-mmap-report.json`.

## Actual loader-to-physical-allocation composition

```sh
make test-multiboot-mmap-boot HEPTA_COMPILER=/absolute/path/to/native-compiler
```

This target executes the real discovery boot suite and retains its report as
`build/multiboot-mmap-boot-report.json`. The observer copies the actual raw
loader bytes into the documented request without interpreting record sizes,
fields or attributes. It calls native HIA measurement and canonicalization,
passes those output bytes to the original HIA E820 admission and initializer,
then uses the original HIA multi-arena allocator on actual physical RAM.
The assembly record-parser loop was removed from this fixture.

The diagnostic stream includes the complete raw input and complete native
canonical output. The host's streaming oracle must reproduce every canonical
byte before its independent interval oracle checks the discovered arenas.
The original machine-code bytes of all four HIA objects are bound through
symbol renaming, final linking and the QEMU-loadable container conversion.

The eighteen-run suite boots PC with 8 MiB RAM and Q35 with 12 MiB RAM. Their
different actual maps yield different metadata and allocatable page counts.
Every discovered page is allocated, physically filled, read back and released;
byte-range reservations protect seven separately seeded physical pages. A
malformed final raw record must be rejected by both parser operations while
the full canonical-output capacity remains unchanged. Two actual native
parser mutants are also exercised: skipping the malformed late record and
disabling legacy rows. The disabled-row output must be refused by the actual
native E820 gate. Existing initializer and physical corruption controls remain
part of the same suite. Every expected failure requires its explicit diagnostic
exit; timeouts do not count as success.

This component owns variable-width record parsing and canonicalization. Loader
header discovery, physical-pointer provenance, mode switching, initial page
tables and the rest of the boot path remain separate obligations. The full
Linux acceptance gates remain HOLD.
