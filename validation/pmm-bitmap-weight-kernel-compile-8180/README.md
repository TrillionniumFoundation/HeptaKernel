# Named PMM kernel consumer: actual double compile

Approved request 8e9e911 ran once after checkpoint 202b70b1. The unchanged 53f coordinator invoked the original 58c compiler exactly twice. Both calls exited 0 with empty stderr and produced identical 8,112-byte objects. The complete 5,774-byte text is identical to the previously verified 40bc consumer. The original canonical ELF checks, complete metadata checks, and five-object closure passed: 11 exports, 6 imports, 7 external CALL relocations, and 5,600 metadata bytes.

All 20 fixed inputs and 43 original compiler qualification files were checked before and after execution. The 600-second outer supervisor exited 0, confirmed that its process group was absent, and preserved the complete startup record, terminal record, stdout, and stderr. The two compiler calls took 0.016148 and 0.017011 seconds. The original report and object are included as individual files.

The archive preserves all 78 original files with their original modes: 35 run files and 43 qualification files. Full decompression and a byte-for-byte comparison of every member passed. The canonical Base64 transport was fully read back from Git. The measured final custody scope was 24,517,976 bytes under the 128 MiB limit. Selected original files are also published individually; the archive is the complete original collection.

No linker, GCC, target native entry, QEMU, or Analyzer ran. Kernel linking, the ten COW hardware cases, and whole-kernel stack qualification remain pending.
