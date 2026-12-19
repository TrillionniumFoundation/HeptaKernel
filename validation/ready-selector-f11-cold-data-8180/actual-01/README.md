# Fixed f11 archive: new cold data restoration

This packet records one new data-only restoration of the previously retained f11 archive. The new restorer source is `4565b21a331ad273a82edf499794e98e4e558f5c`; the exact recipe is `c8c9861a87f299758795500bf0f6ec98dc80de79`. ROOT read both complete files and authorized a single first observation after the seven local inputs passed whole identity and mode checks.

The sole restorer invocation returned original tool terminal `f2c1fb`, exit 0, in 0.072890971 seconds, without a session. Its complete standard output is 576 bytes; standard error is empty. The separate new saved-file reader returned `cac226`, exit 0. Neither operation invokes an archived member or an old producer.

## Complete retained data

The fixed original manifest `c71df159aa1e5672c5f6bd7f7f1be0820fb2084a` identifies five canonical base64 parts, a 205,923-byte gzip stream, a 2,242,560-byte USTAR stream, and all 18 regular members totalling 2,218,777 bytes. The restorer checks every complete part, the joined gzip identity, bounded single-stream EOF, CRC32 and ISIZE, the complete tar identity, every header checksum, exact member name/mode/size/content identity, duplicate/link exclusion, all padding and complete EOF before creating the output root.

The new source and all six original input files total 307,427 bytes. Before and after copying, all seven files are completely reread with identical bytes, SHA-256, Git identity and filesystem stamps. Every output is created exclusively with mode 0600, fsynced and read back; the restored tree has exactly the declared directories and 18 files. Directories are mode 0700.

## Current handoff

The data root is:

`/tmp/heptakernel-8180-f11-cold-data-01/restored`

Each original member remains at its exact relative archive path. For example, the object is `restored/inputs/stack-object.data`, the decoded report is `restored/data-01/f11-decoded-report.json`, and the original old decoder receipt is `restored/original-execution.json`. The new restoration receipt is outside that tree at `/tmp/heptakernel-8180-f11-cold-data-01/restore-report.json`.

The new report is `285536c0328a4f2ad11743e5989f2ce3ce05ea75`, 22,233 bytes, with status `SAVED_DATA_COLD_RESTORE_COMPLETE`. The new original-execution record is `a003fbc14d9be12811fd1113b3d3e53b2ef2cfd6`. It preserves the unique initial/final return, exact invocation, complete stdout/stderr identities and text, and the separate preparation. A success-looking report alone is insufficient: require the original exit-zero record, complete empty stderr, no independent failure marker, and exact whole file identities.

## Scope

This restores saved bytes. It does not resume original job 2198e4, invoke a decoder/proof/flags/tail method, import an archived source, load an object, compile, execute or emulate target code, boot a guest, or update a ref. The restored source files and object are ordinary data copies. Any future new data consumer retains its own preparation and first-observation requirements.

The source-stage recipe remains unchanged. All original archive data and the old producer records remain unchanged. The local recovered files can be copied read-only into separately prepared task roots; their presence does not establish any later proof result.

## Resource and failure boundaries

The new Python process uses isolated, no-site, no-bytecode mode under a cleared environment. CPU is limited to 30 seconds, address space to 256 MiB, each file to 4 MiB, and descriptors to 64. SIGALRM retains its default hard termination through shutdown at 60 seconds; the external recipe imposes KILL at 65 seconds. Decompression is bounded to the exact tar byte count plus one rejecting byte. The report is bounded to 256 KiB.

Failure after output creation attempts an independent immutable failure marker and preserves the first exception on stderr. Hard termination may leave partial files or no complete receipt; it is not success. The observed invocation completed normally and the saved-read result explicitly found no failure marker.
