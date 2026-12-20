# Import-start object layout qualification

The archive retains both full boot sources, both actual assembler objects, four complete command streams and the r2 report. Every one of its nine members was read back and matched the manifest before publication.

Actual result: **PASS_OBJECT_LAYOUT_ONLY**. Two assembler invocations preserved 133 original storage/absolute symbols, 17 data and 275 rodata pointer bindings; all 39 changed-object controls were refused. No HIA compile, native entry or guest execution is claimed.

The proposed copy occupies data offsets `[624,731)`, immediately after the original 512-byte runtime. It reproduces the canonical 107-byte rodata request. Every other data payload byte is unchanged. The startup owners' source-bound preserved regions cover the copy. The six argument words, snapshot and coordinator full-u64 guards, fatal target and 34-to-33 assembly call change are bound against actual object bytes.

The original production assembly remains unchanged. These are relocatable-object results; final physical placement, complete original providers, the 101-object image, all four stack proofs and guest behavior remain separate gates. Repeat the object campaign with `python3 -I -S -B tests/test_disk_init_import_start_layout.py --output build/import-start-layout-new`.
