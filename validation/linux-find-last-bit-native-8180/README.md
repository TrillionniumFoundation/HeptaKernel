# Last-set-bit original native observation

Status: **LINUX_FIND_LAST_BIT_GUARDED_1844_PASS**.

One original session (32137, terminal exit 0) executed two calls to the fixed original HIA compiler, one GCC version query, two C builds and two native fixtures. The two HIA objects matched in full. Both native fixtures passed 922 entries; all seven commands had empty stderr. No automatic target rerun occurred.

See [report.json](report.json), [execution.json](execution.json), [root-archive-review.json](root-archive-review.json) and [manifest.json](manifest.json). The archived original report is also present inside the full archive; these copies have the same complete bytes.

`original.tar.gz.b64` is canonical Base64 with one trailing newline. Decoding gives a 279,306-byte gzip archive (SHA-256 `86392e64b4b1704e4041a75aa88ba80bc0a53d1ebd3fe87fa725872f81b3f3b3`). Its 1,536,000-byte TAR contains all 54 original ordinary run files and their original file modes. Every member was fully read and rehashed after decompression. The 4,680-byte HIA object is additionally available as [last-bit.o](last-bit.o).

[native-stdout.txt](native-stdout.txt) is the full common transcript of the two separate native executions. Both individual original streams remain in the archive, together with before/after command records, compiler stdout/stderr, both native binaries, saved C preprocessing/assembly/object intermediates, exact helper/source copies and the original compiler.

[seal-completed.py](seal-completed.py) is a saved-data archive method; it does not execute the compiler or fixtures. The archive contains run files and tool identity records, not complete host system libraries. Kernel/IRQ stack and guest qualification remain separate. See [the component documentation](../../docs/linux-find-last-bit.md).
