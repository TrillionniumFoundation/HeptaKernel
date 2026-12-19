# Original data-only source construction: actual 01

This packet retains the complete first successful execution of the new data-only source constructor and an independent read-only inspection. The producer was invoked once by the ROOT operator. The reviewer did not rerun that producer, any saved project method, compiler, generated HIA, native unit, or guest.

## Recorded result

The constructor produced the historical compiler source as 570,742 complete bytes. Its SHA-256 is `42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715`; its Git blob is `6fc7d083902a2a5aafd9a3cd8c68bb4fff9d593b`. The construction document has 133 functions, 1,847 blocks, and 9,560 operations.

A separate 570,753-byte input changes only the first header line to the supported `hepta.hia.link-compiler.v1 selfhost_exec` profile. Its SHA-256 is `b6dff397065cd77b8bcf7c517e4a10355ccc4fa63931cca1c4d13b8bbcb5201f`; its Git blob is `0c525556710436dc2dfe460872f3979defa50867`. The complete 570,701-byte suffix after the first LF is identical.

The preserved original receipt reports `EXACT_HISTORICAL_SOURCE_RECONSTRUCTED_NEW_HEADER_DERIVED`. It is 13,564 bytes, blob `f2ad09eef5195f566cc898394b669348a2cfc5a8`. The full original stdout is 583 bytes and exactly binds the receipt and both source identities; stderr is empty.

## Original execution and custody

`original/execution.json` retains the complete ROOT execution record: one attempt, initial tool chunk `ff537d`, session `79320`, final chunk `df849d`, exit code 0, and the original argv, source/interpreter preflight, and redirected output locations. This is a preserved operator tool record, not a new remote attestation.

The original invocation used isolated Linux CPython with `-I -S -B`, the fixed constructor `70c242a3717113191683225dfacf1974a4370a13`, and the frozen 22-file input directory. The reviewer read all 377,776 input bytes, checked each full SHA-256/Git identity and input order against the constructor and receipt, and checked them again after preservation. It also read the recorded interpreter image as data and matched its complete SHA-256 and length.

The original output directory contained exactly the six declared files and no construction-failure marker. That observation is combined with the successful original terminal, complete stdout/stderr, receipt, and full byte checks. Marker absence alone is not treated as evidence of successful execution.

## Complete original files

Ten originals are retained individually and inside `originals.tar.gz.base64`:

- Six output files, including the complete 4,734,151-byte construction document and both authoring-text stages.
- The exact constructor source used in the invocation.
- Complete original stdout and stderr.
- The original execution record.

Their total payload size is 6,235,143 bytes. `original-file-inventory.json` records each original path, original mode, complete length, SHA-256, and Git blob. Retained copies and archive member modes are 0600. The archive normalizes member timestamps and owner metadata; all member payload bytes are unchanged.

The gzip archive is 486,793 bytes, SHA-256 `f4bd51b8ec4c9dea28fb1c4691692e3ed89fdc9f60d7620bf1e588d422e37070`. Its complete base64 text is 657,601 bytes. The reviewer read the saved base64 back, decoded it strictly, decompressed the entire gzip stream, enumerated all ten regular archive members without extracting them, and compared every complete member with the original bytes.

## Independent read-only inspection

`independent-readback-method.py` is a new data-preservation reader. Its original tool execution is retained in `independent-readback-execution.json`: initial chunk `3876e7`, session `37888`, final chunk `8b6c93`, exit code 0. This reader performs standard file, JSON, AST-literal, hashing, tar, and gzip operations. It never invokes the constructor, imports project modules, or executes saved or generated code.

Its complete report is `independent-readonly-review.json`, status `ORIGINAL_DATA_CONSTRUCTION_OUTPUTS_AND_TERMINAL_VERIFIED`. It checks source/input/output identities, exact first-line-only derivation, complete construction-document shape, absent exports, declared read/write/trap effects, terminal-to-receipt-to-stdout relationships, whole archive readback, and unchanged originals after reading. Static document checks do not grant `VerifiedProgram` qualification.

The source and definition-provenance package is in the parent directory. The separate source reviewer READY is `92a1c7a5fd72d841bfa0226f415d4b8769540164`.

## Scope

This dataset establishes successful exact source reconstruction from the fixed upstream source closure and a new first-line derivative. It does not recover custody of an old artifact archive or historical executable. It does not record a compiler build, a ready-claim kernel-module compilation, kernel execution, CAS behavior, or scheduler qualification.

Later new compiler builds and object-only kernel-module compilations have separate original records and must be assessed from those records. The stopped ordinary32 loader/owner/native/guest paths remain outside this evidence.
