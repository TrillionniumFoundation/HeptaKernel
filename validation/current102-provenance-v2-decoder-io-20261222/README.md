# Decoder IO component evidence

See [the complete scope and obligations](../../docs/current102-provenance-v2-decoder-io.md).

The final current-source campaign passed 14 tests: 24 actual original readers,
72 calls, three real ELF/objdump decodes in the shared epoch, and 307 complete
final input rereads. The reader receipts are synthetic IO fixtures, not compiled
kernel provenance. Full-image differential qualification remains HOLD.

`raw-evidence.tar.xz` retains all 771 archive members, including the separately
labelled 14/4/6/6 worker cohorts and the zero-test missing-ASM preparation failure.
Its SHA-256 is `b3d49d6ab096f8551116dc46f70cddf20d2ba4829c8e3ab1f88c196c89f954c0`.
The original pre-reset 13-test raw records remain missing and are not recounted.

`archive-readback.json` records complete member and original-input rereads.
`independent-readback.json` records a second readback and extraction of all 337
current source files. The earlier extraction receipt is retained separately.
Run `python3 -I -S -B check_archive_extract.py` beside the archive in a fresh
directory to repeat extraction verification. It executes no tests or guest code.

Absolute paths inside receipts are preserved. Older summaries' unmodified-source
flag means disk source; isolated negative workers deliberately modify memory.
The original timeout branch remains unexecuted and global IO interception is not
claimed. No production runtime route is changed.

The primary reviewer additionally reread every archive member and all 770
original source paths, compared the 337 current sources with both command
snapshots, and checked the actual current-reader and namespace worker records.
See [root-review.json](root-review.json). The exact historical
[root-review-driver.py](root-review-driver.py) retains the original workspace
paths; the portable archive extraction check is the separate command above.
The review executes no additional tests, compiler, kernel code or guest.
