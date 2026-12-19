# Complete originals of eleven new kernel module compile pairs

This packet preserves exactly the 140 original files from the completed, newly authorized compiler-only runs. The publication prefix is `validation/ready-selector-kernel-closure-8180/actual-01/custody/`.

## Observed result and boundary

The new preservation reader completed with original terminal `4c5920`, exit 0, after initial terminal `ea71c3` / session 89912. Its complete stdout is retained, and stderr is empty. It read 140 regular files totaling **11,323,932 bytes**, checked every archive member against the original complete bytes, reconstructed all six Base64 parts, and completely read the originals again before reporting success.

The original record contains **11 successful outer terminals and 22 successful child compiler calls**. Both outputs of every pair are byte-identical. One set of eleven objects is 482,744 bytes, their reported complete text spans total 475,550 bytes, and the eleven complete HIA inputs total 557,492 bytes. These are observations of the saved original runs. The preservation reader did not invoke any compiler, saved script, generated object, native unit, guest, or old workflow.

This packet establishes custody and consistency of original bytes, recorded commands, streams, reports, and terminals. It does not establish scheduler execution, CAS behavior, a new stack bound, or source-to-machine semantic correctness. No historical native qualification is inherited. Independent ELF and stack work is separate.

## Fixed original records

- `original-executions.json`: 44,129 bytes, Git `be0a804779fd5e6b2602c3936cc0fe0abae2b788`, SHA-256 `7442dda95d370389b24093fd1db9092ddede329f2e5e387c0cc51a6abe07e2ea`.
- `actual-output-identities.json`: 15,760 bytes, Git `2c6df044eeff121e9a2d17b6a998067d3d6f737c`, SHA-256 `56cb90c547dfbc2f7fe6ac73f1cafd5981a75617fcca193fca6bbc26f804ba64`.
- The retained previous whole-original readback terminal is `c011c9`, exit 0. Its complete output is in the archive; the preservation reader independently binds its reported full files and report/stdout/stderr text to the current original bytes.

The archive includes eight root files and twelve files for each module. The root files are the original observer source, original-executions record, actual-output identities, preflight method and terminal, root source review, original readback method and terminal. Each module contributes its external spec, nine scene files (compiler, complete HIA input, observer, two outputs, report, copied spec, and two compiler stderr streams), and the observer stdout/stderr pair.

`original-members.json` lists all 140 paths, full SHA-256/Git identities, original permission modes, and original stat metadata. No original method is imported or executed. The duplicate compiler copies remain full independent archive members.

## Archive and exact reconstruction

The gzip archive has **2,255,781 bytes**, SHA-256 `be44f66d8bd4d984cd9e305655cbd137bf60bda9ecb2e4d762ccba400aa7930e`, and Git blob identity `3ff78aea079095dba3452ef6431348ee217d5df3`. This identity is for the reconstructed binary archive; publication carries the six text parts rather than claiming that a separate binary Git blob was uploaded.

Use the exact ordered parts from `archive-manifest.json`. Each part has at most 524,288 Base64 characters followed by exactly one LF. Verify each whole part identity first. Remove its one final LF, concatenate the remaining ASCII bytes in ordinal order, and strictly decode standard Base64. Verify the reconstructed gzip's complete byte count, SHA-256, and Git blob identity before reading it. The manifest also pins the uncompressed USTAR stream and the complete Base64 stream without part linefeeds.

The USTAR entries are in lexical path order, with mode 0600, uid/gid 0, mtime 0, and empty user/group names. The original modes remain in the inventory; execution permission is deliberately absent from archived data copies. Gzip uses level 9, mtime 0, and an empty filename. The preserver verified every regular member's whole content without extracting any member to an executable location.

The six parts plus manifest are the complete archive transport. The 140 originals are not redundantly published as 140 additional leaves. ROOT may publish readable reports separately.

## Method, failures, and terminal handling

`preserve-original-pairs.py` is a new standalone standard-library data reader. It opens fixed directories and regular files without following symlinks, verifies an exact 140-path roster, limits each input to 2 MiB and the aggregate to 32 MiB, checks stable file identities before and after reads, and preserves original bytes. It validates the two fixed top-level identities before using their contents and rejects duplicate JSON keys.

The method creates only fresh output files, reads each saved result back in full, verifies the complete archive and all members, then postreads the originals. On failure it retains `preservation-failure.json` when possible and reports the original failure; a saved success JSON alone is insufficient. This observed invocation has exit 0, complete retained streams, and no failure marker. There was one preservation invocation and no retry.

The actual launch command and original initial/final tool terminals are retained in `preservation-execution.json`. The archived producer/method sources are evidence, not instructions to replay. All previously stopped execution paths remain stopped.
