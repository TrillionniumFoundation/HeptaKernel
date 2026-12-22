# Complete ext2 directory payload candidate

`src/ext2_dir_linear.hepta` accepts a complete resident ext2 image, an eight-byte little-endian inode number, and a writable output view. It returns the full directory payload length after checking the inode and every mapped directory block. This provides the input needed by the separately qualified ext2 directory snapshot converter.

## Implementation

The author retains twelve complete helper bodies from `src/ext2_readonly.hepta`, whose source is pinned at 57,666 bytes and SHA-256 `e2adb7b5079ab0aff9922b276f9522b72a20f57a5858c96a64fad6ad29fc7bf6`. The helper transformation changes only function definitions and internal call names to the `edl_` namespace. Reversing those substitutions must recover every original helper byte. The original ext2 entry point and its regular-file behavior remain separate.

The new entry validates the request shape, original filesystem profile and allocated inode, directory type, nonempty aligned size, one MiB limit, declared filesystem volume, and output capacity. It resolves the entire directory's direct and indirect mapping before the first output store. A missing or unallocated directory block returns an error. Successful output contains exactly the raw directory bytes; the suffix remains unchanged. The original image and request are read-only.

The function does not validate directory entry records or publish a descriptor position. Its caller passes the private linear payload to `native_ext2_dir_snapshot` for record validation and conversion. The immutable-image and disjoint-view preconditions are part of the ABI.

## Current evidence

The retained source-stage record in `validation/native-ext2-dir-linear-source-20261222` contains two actual compilations of the final volume-bounded source. Both emitted identical 34,616-byte ELF objects with one exported borrowed-view ABI record, parameters `[6,6,7]`, effect mask 14, and no external call relocations.

This record contains **zero calls to the new native function and zero guest executions**. Native semantics and three-component composition are a separate qualification step. This source-stage result does not change Linux syscall coverage or any full-kernel completion gate.

`tests/ext2_dir_linear_reference.py` independently authors 33 selected cases. Its main image contains a one MiB directory across 1,024 distinct, permuted physical data blocks and direct, single-indirect and double-indirect mappings. Selected errors include a missing final data block, invalid allocation bits, insufficient output, wrong inode type and a directory whose aliased logical extent exceeds its declared filesystem volume. The source check only validates the fixture author; it executes no HIA.

The three complete original e2fsprogs images are retained in the compressed input archive. Their byte identities and the original six debugfs directory dumps are unchanged. They are unmounted images; no Linux ext2 mount or syscall execution is claimed.

## Reproduce the source

```sh
python3 -I -S -B tools/author_ext2_dir_linear.py --check
```

The generator needs the pinned original ext2 source already present in this repository. The ordinary Views compiler consumes the generated HIA on standard input and emits its ELF object on standard output. The retained command records identify the actual compiler used and its complete inputs and outputs.
