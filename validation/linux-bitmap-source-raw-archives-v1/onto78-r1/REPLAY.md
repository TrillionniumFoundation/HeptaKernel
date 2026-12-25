# Replaying the Onto raw archive

This directory preserves the existing Onto78 SOURCE JSONL outputs in complete deterministic gzip form. Read `root-result.json` for the verified scope and `root-row-map.json` for exact repository paths and immutable object identities. Each text dependency has a complete verified Git read; each binary row is bound to a retained original CREATE acknowledgement and all original compressed pages.

## Binary reconstruction

- `raw/corpus.jsonl.gz.part-000`: bytes 0..393216, actual Git object `09970802b47ef10d5301edc02e2211c148abebec`.
- `raw/corpus.jsonl.gz.part-001`: bytes 393216..786432, actual Git object `9ec8ffedb99d33ccb3983ee6d909e70fb780a197`.
- `raw/corpus.jsonl.gz.part-002`: bytes 786432..1046164, actual Git object `84f2d96a0ec3928c973abe34535991efc6a2d530`.
- `raw/goldens.jsonl.gz`: bytes 0..76138, actual Git object `b18ced6ebd53ac8973e4e89dd89185497fb059c5`.
- `raw/properties.jsonl.gz.part-000`: bytes 0..393216, actual Git object `169ba9220c7731420ea45202788907c2ea083b84`.
- `raw/properties.jsonl.gz.part-001`: bytes 393216..698557, actual Git object `62db44fc11517d6de9523f12ba245f9f1d8c9f2d`.
- `raw/mutants.jsonl.gz`: bytes 0..11684, actual Git object `b7590f8230f613d4813eaa88b604a15fb05668b2`.
- `raw/parser-refusals.jsonl.gz`: bytes 0..2819, actual Git object `88c7e24a7dc0d03caad5b7744580a83b1067bd60`.
- `raw/refusals.jsonl.gz`: bytes 0..2270, actual Git object `1b0c7b1c2e34d5909c428539533c6b541f111909`.

For a stream with multiple parts, concatenate part bytes in increasing part index, with no separators, to obtain its gzip stream. Only four streams were actually created as whole gzip objects. The corpus and properties whole compressed Git identities are computed from complete ordered parts. Keep this distinction when reporting materialization.

## Complete original text and process replay

Use the role map to load the original report capsule and the thirteen durable-file capsules. For a nonempty text capture, restore the lexical projection with helper `f0cfdfd1a847e8675155e5630b46c32377364d97`, verify its whole factored identity, then call `originalUtf8CaptureFactoringV1(I).restore` from helper `e4e214b95ce540d5052b010ecfb7bcdcf6bbf829`. Empty files retain their actual zero-byte page directly. Verify original request strings, original response strings, immutable versions, every page, numeric lexemes and the final full file with `d885924390a9c113663666eed16589e8be232788` and the unchanged integrity helpers. Supply the same nine private slot values whose exact byte lengths and hashes are recorded in each envelope.

Run `verifySourceRawGzipArchiveReport(I, reportText, adapter, pinText, privateBase)` from `9f2f5d156def3c5a59a7c7a61ec80ddd58f6fca5`; take `adapter` from the report-adapter role and `pinText` from the complete original stdin.bin. The complete 58-check result must equal the collector-report-review role.

Run `verifyOntoArchiveProcessAndAuthority(I, PVsource, rootText, files, initialAuthorityText, finalRecord)` from `6834b41f7b0b35688f0524c3cac55c27d5e79ca9`, using the unchanged process verifier in helper pack `2e4c35e3d0e95a791b1db9c2b890b594212bd493`. The complete result must equal collector-process-review. This request has nine fields, supplied stdin, omitted env and omitted CPU quota: the unchanged verifier naturally returns 23 process checks. The wrapper adds fourteen authority checks.

## Independent complete gzip replay

Call `verifyCapturedSourceGzipFile(indexText, originalReportText, readCapsuleByIdentity, T, I, privateBindings)` from `61010f3acf30ce85565148d6442db9ff5d42d67d` for each of the six stream indexes. `T` contains the complete fixed pako, jssha, gzip-byte-consumer and projector texts named in the helper roles. The callback returns the complete UTF-8 opaque capsule, not a UTF-8 interpretation of the binary gzip object. The helper restores every exact original binary response and CREATE request/ACK, verifies contiguous fixed-version pages, and streams their complete bytes through independent gzip, CRC, SHA-256, Git identity and line-count checks. It does not evaluate the decompressed JSONL or accumulate an entire raw buffer.

Corpus uses the unchanged base result. The five later collector results also include `onto_source_binding`. Derive that field by independently comparing decompressed bytes, SHA-256, Git identity and rows with the frozen original SOURCE report at capsule `1121acfc7d32bb30123c713ae10f6adcbde04f4a`, and verify the original performance contract remains BLOCKED at 65536/8192. Do not copy the expected binding without this comparison. The complete extended results then match the retained result objects.

## Original Git records and recovery limits

The original Git receipt capsules use helper `b28b754d2c40608c32180122bdd84774b99db3b2`. Resolve every factored payload through the object map, restore exact escaping layers and verify the complete original request and response identities. The root resolved all such dependencies and replayed 219 original Git records across eight capsules. These retained records are a specified evidence subset; they do not replace missing historical responses.

The reset boundary is explicit: 63 original H records were retained before recovery; 27 new authorized read-only originals completed the capture. The unknown earlier goldens attempt remains separate, and old ordinary Git response strings that were lost are not fabricated. The nine actual binary CREATE ACKs remain complete. This replay performs data verification only and does not restart SOURCE, archival, native or kernel processes.
