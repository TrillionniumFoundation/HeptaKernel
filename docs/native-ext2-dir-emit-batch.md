# Native ext2 directory batch coordinator

`native_ext2_dir_emit_batch` connects the existing immutable-image directory linearizer, ext2 record snapshotter, and Linux `dirent64` emitter in one HIA call. The export takes three externally disjoint resident views: the complete image, a caller-owned context, and output.

## Data ownership and layout

The context is exactly 1,312,896 bytes. The first 24 bytes contain the inode number, current directory byte cursor, and output byte capacity as little-endian unsigned 64-bit values. Bytes 24–31 are reserved and preserved.

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Authoritative control | 0 | 32 |
| Linearizer request | 32 | 8 |
| Snapshot request | 40 | 48 |
| Emitter request | 88 | 32 |
| Preserved alignment bytes | 120 | 8 |
| Linear directory working area | 128 | 1,048,576 |
| 64 snapshot slots | 1,048,704 | 264,192 |

Request and working regions are scratch. They can change before a later refusal. Only the cursor word in the authoritative control can change. The image, inode number, capacity, reserved word and alignment bytes remain unchanged. The output follows the existing emitter's complete-record prefix rules, including preservation of alignment padding and the unused suffix.

The caller owns valid, resident, physically disjoint mappings for the full call, serializes the context and output, and keeps the image immutable. No borrowed view is returned or retained.

## Native call sequence

1. Validate the exact context extent and capacity, including the emitter's signed-32-bit capacity limit and the output extent.
2. Call the unchanged `native_ext2_dir_linear` to validate the image, inode and complete block map before copying the directory into the working area.
3. Read block size, inode limit and filetype feature from that same validated immutable image.
4. Call the unchanged `native_ext2_dir_snapshot` for full record preflight and up to 64 records.
5. Locate the first live entry after any leading deleted entries.
6. Call the unchanged `native_linux_dirent64_batch` using exactly the actual populated snapshot prefix.
7. Commit the emitter's actual cookie. An empty batch commits the snapshot's EOF cursor.

A positive return advances only through emitted complete records. A short output or invalid first name leaves the cursor at the first live entry after skipped deleted entries. A positive prefix followed by either condition retains that prefix and its next cookie. Image, block-map, structural and invalid-cursor refusals do not advance the authoritative cursor. Full-directory structural preflight still differs from Linux's per-page partial-success behavior.

An empty batch returns zero and advances through remaining deleted entries to the directory's end. A capacity of zero can therefore produce either EOF or the original emitter's first-record refusal; it does not suppress directory validation.

## Existing compiler and provider contracts

The coordinator uses the already locked `hepta.hia.program.disjoint.v1` profile. Simultaneous sibling views have literal constant intervals. Private adapters receive these already disjoint roots and trim dynamic directory or snapshot lengths before calling the unchanged providers. This preserves the existing compiler's rule that arithmetic-derived sibling intervals are not statically proven disjoint.

All three imports have result `u64`, effect mask 14 and metadata contract 1. The linearizer parameters are `readbuf, readbuf, mutbuf`; the snapshotter and emitter use `readbuf, mutbuf, mutbuf`. The single exported entry uses six machine register words.

The author retains the three complete little-endian word helper bodies from the pinned snapshot source, changing only their function names. Provider source bodies are kept as separate original objects. The native prelink gate must admit the four exact objects before linking. Their three declared call relocations must account for every linked text change.

## Qualification boundary

The two initial final-source compiler executions produced identical ELF objects; their original compilation-only checkpoint is retained. The separate [native host qualification](native-ext2-dir-emit-batch-native.md) now executes this same source and object through 220 coordinator calls per fresh and saved round, with complete four-object binding and independent root readback. Guest execution and FD/OFD integration have their own qualification records.

This is a bounded resident batch operation. It does not resolve file descriptors, own an open file description, copy through faultable user mappings, handle concurrent namespace changes, integrate the default syscall table, or qualify the complete Linux `getdents64` behavior. A single call returns at most 64 entries; a caller can continue with the committed byte cursor.

The source uses a separate loop block for deleted-entry scanning. The first diagnostic version attempted to target the function entry block and was refused with original compiler error 18; that failure is preserved. The compiler and its original profile lock were unchanged.

