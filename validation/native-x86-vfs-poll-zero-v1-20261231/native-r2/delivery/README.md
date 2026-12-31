# Complete native poll-zero R2 evidence bytes

This byte-preserving capsule contains 654 ordinary project, qualification, and qualified-tool files totaling 27,493,806 original bytes. It preserves the exact 14 native libraries and their admission artifacts, compiler inputs and records, 216 call observations and events, source inputs, terminal reports, replay audit, and 43 qualified compiler assets. The single compressed part is 988,848 bytes. Every archived file was checked against its frozen size, SHA256, and mode before packaging, then checked again through a complete archive readback.

An independent reader restored all 654 files into a fresh ordinary directory and reread every byte and mode. Its first attempt rejected the manifest's 28 legitimate mode-0700 shared objects before creating the destination. The original reader and actual failure streams are retained. The corrected reader admits the exact recorded 0700 mode, uses a new destination, and completed successfully. Neither reader invokes a compiler, loads a subject library, calls a native subject, or starts a guest.

`capsule.json` identifies the compressed part, `members.json` contains the complete source-path and archive-path mapping, and `restored-index.json` records the successful independent readback. The full compressed stream is `evidence.part-0000.bin`; its SHA256 is `141c10b9a6194e09e0ed07f175d7fdd60a9aeeac22bce4a76ffe9a11c446210e`.

Original absolute paths inside reports remain verbatim. The successful operation here is exact byte restoration; it does not claim relocated execution of those reports. The existing native execution and saved replay results are retained under the parent native-r2 directory. Production dispatcher qualification and full Linux acceptance remain separate, unfinished gates.
