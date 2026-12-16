# Original RLIMIT_DATA snapshot compilation

The frozen HIA snapshot source now compiles through the unchanged released borrowed-view compiler. Two empty-PATH original compilations were identical. The original object is 8,208 bytes (SHA256 b5a87d8edd7b5e3bdecbcf4f912d4d829b1cabbc95f3efa9bdda19a2d50f1f45); its complete 7,089-byte text and 352-byte ABI section were preserved by static linking.

The observed metadata is HIALVW01 with one export, parameters [6,6,7], u32 result, effect mask 14, six machine argument words, and no imports or external relocations. The source has 32 local call sites; those are distinct from external metadata call-site records. All 19 source inputs, 43 compiler inputs, 3 tool snapshots, 73 saved artifacts, and original compiler/linker command streams were reread.

The shared views helper and its fixed entry were independently reviewed. Their project Python modules are compiled from the same source bytes whose identities were verified. The CI recorder independently requires clean HEAD == GITHUB_SHA, verifies the checker against the exact HEAD blob before loading it, rehashes the entire closure and command outputs, and recomputes complete static ELF/ABI/text bindings. Its actual report fields were cross-checked against this local result.

The new workflow has not yet received remote CI qualification in this record. No subject entry, native library, privileged path, or guest was executed by this local compile-only qualification.

The 104-byte snapshot contains the soft and hard RLIMIT_DATA byte values followed by the complete original 64-byte break-state record. It captures every input word before publishing outputs and writes its record marker last. Process ownership, synchronized capture, live RLIMIT_DATA enforcement, syscall integration, and complete Linux acceptance remain open.
