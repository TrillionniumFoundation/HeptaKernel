# Original rejected production build: complete byte delivery

This capsule preserves the original first production build and its inputs. The native build remains **FAIL: Stack policy exceeded**. Packaging and restoration success is not native qualification.

The archive contains **1,185 regular files / 47,973,450 original bytes**: all 1,002 original build outputs, 122 frozen source inputs, 50 qualified tool assets, the original reports, the separate static diagnostic journal, and the exact control scripts. All paths were an explicit allowlist. No private runtime job directory, process enumeration or unlisted tree was read.

`evidence.part-0000.bin` is a complete XZ-compressed tar stream, 1,605,396 bytes, SHA-256 `4853ecd84133e51a769464cb0ec13f52a4b4bb59759eb2be9420a7a628dde626`. Its Git blob is `64833632e6ccdece9823139285b1bebad1ef6be2`. `members.json` pins every original member's bytes and mode. A separate reader reconstructed all 1,185 files and verified each complete file and POSIX mode; `restored-index.json` was independently compared with the complete original member manifest.

The first packing attempt rejected an incorrect assumed 0600 mode for four ordinary controller scripts. Read-only `file_info` established that their actual unchanged mode was 0660. Both input specifications, the original failure, and the exact metadata correction are retained. The second pack used a new output directory and the same packer source. No source, native output or qualified tool changed, and no native build or target was rerun.

All packing and restoration steps used zero compilers, zero native decoders, zero subject library loads, zero subject calls and zero guests. Absolute paths inside the original reports are preserved verbatim; the restored tree is a byte copy, not a new runtime or relocated execution. The source/evidence commit is `a97eb4e718478233f116f862b40287331d2b42e8`.
