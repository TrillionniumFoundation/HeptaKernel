# Native qualification of the single HIA directory coordinator

This campaign executes `native_ext2_dir_emit_batch` as one native entry call. The HIA coordinator calls the original ext2 directory linearizer, ext2 record snapshotter and Linux `dirent64` emitter through three real linked call relocations. The host supplies the image, the complete 1,312,896-byte context and output; it does not orchestrate those three provider calls.

The ABI and ownership rules are described in [the coordinator documentation](native-ext2-dir-emit-batch.md) and `compatibility/native-ext2-dir-emit-batch-abi.json`. This qualification covers that resident batch boundary. It does not add FD/OFD ownership, faultable usercopy, default syscall integration or general Linux `getdents64` acceptance.

## Actual execution

The successful fresh campaign ran on AI395 in the independent `ext2-dir-coordinator-native-r2` directory. A separate saved replay then reexecuted every retained call and regenerated its input bytes and independent expected result. Neither run changed earlier mapper or snapshot receipts.

| Execution | New HIA compiler executions | Coordinator calls | Mutant coordinator calls | Original native gate calls | Guest executions |
| --- | ---: | ---: | ---: | ---: | ---: |
| Successful native r2 | 15 | 220 | 3 | 4 | 0 |
| Saved replay of r2 | 0 | 220 | 3 | 4 | 0 |
| Retained failed harness r1 | 9 | 0 | 0 | 1 | 0 |

The r2 compiler executions comprise two identical Disjoint compilations of the coordinator, two identical Views compilations of each of the three providers, two identical Disjoint compilations of each of three intentionally faulty coordinator controls, and one Core compilation of the unchanged native prelink gate. Core, Views and Disjoint were reused only after their original validators and locked identities passed. There were no new compiler bootstraps.

The complete new-r2 execution contains 76 selected boundary calls and 144 calls that walk seven directories to EOF. The maximum synthetic directory is 1 MiB, with 1,024 independently permuted data blocks and real direct, single-indirect and double-indirect pointer tables; all 1,026 live records are emitted. The six original e2fsprogs directory exports across 1,024-, 2,048- and 4,096-byte block sizes contain 249 live records, all checked against the retained original debugfs names, inode numbers and types. The existing complete filesystem images and original directory export bytes are reused without mounting them or rerunning e2fsprogs.

Only external coordinator, mutant and native-gate entries are counted here. Internal HIA provider calls are not independently instrumented. Guest executions are a separate qualification and are not credited by these host receipts.

## Independent bytes and boundaries

`tests/ext2_dir_emit_batch_reference.py` takes the independently authored expected linear directory bytes or the retained original debugfs payload. It uses the original independent flat-record snapshot oracle and direct `dirent64` oracle. It never calls the tested HIA functions to obtain an expectation.

Each call compares the entire context and output, not only the emitted prefix. Checks include the authoritative inode and capacity, reserved control word, unused alignment bytes, temporary requests, unused directory capacity, all snapshot slots, output record padding and the unused suffix. Read-only image mappings and guard pages surround the three separately owned views. The complete original and expected/observed buffers are retained as compressed content-addressed files.

Selected cases cover exact context shape, zero and out-of-range output capacities, mapping errors before any directory copy, leading and trailing tombstones, record-boundary and invalid cursors, zero-capacity EOF, unknown and disabled file types, invalid names after a valid prefix, embedded NUL bytes and slash detection beyond NUL, maximum-length ext2 names, malformed late directory records, the last maximum-directory record and EOF. The full walks repeatedly use short capacities and resume from the actual committed cursor.

Three source mutations are compiled and admitted through the same four-object path. The whole-context oracle rejects committing the snapshot end after a partial emitter result, retaining a leading tombstone as the first-live cursor, and failing to commit EOF. Their return values alone are insufficient to detect these mistakes; the actual committed cursor is compared.

## Native object and loaded code binding

The original native gate admits the exact four sealed ELF object buffers. It records return code, complete output and workspace before assertions. The acceptance header has four objects, seven ABI records and three relocations. The subsequent words contain a topological ordering: each provider must precede the coordinator, every object occurs once, and the rest of the output is zero padding.

The linker receives those same sealed file descriptors. There are no undefined symbols in the resulting shared object. Every byte of each original text section is checked against the linked text after applying only its declared `R_X86_64_PLT32` call operands with addend -4. The complete loaded text is then compared against the linked file before execution. The saved campaign repeats admission and code binding before replaying all coordinator and mutant calls.

The first harness revision incorrectly treated the first topological-order word as a fixed zero. Its original FAIL, source closure, nine compiler executions, one gate call and complete gate output/workspace remain in the archive. That revision did not preserve the numeric gate return before its assertion; the value is reported as unknown and is not reconstructed as zero. No coordinator or mutant entry executed in r1. The r2 fix changes the harness's interpretation and logging of the existing gate contract; coordinator HIA, ABI and reference bytes are unchanged.

## Reproduction

Use fresh output directories with the original qualified compiler trees:

```sh
python3 -I -S -B tests/test_ext2_dir_emit_batch.py \
  --core-compiler build/hia-bootstrap/native-compiler-rebuilt-2 \
  --views-compiler-dir build/hia-link-views-bootstrap \
  --disjoint-compiler-dir build/hia-link-disjoint-bootstrap \
  --output build/native-ext2-dir-emit-batch

python3 -I -S -B tests/test_ext2_dir_emit_batch.py \
  --verify-only build/native-ext2-dir-emit-batch/report.json \
  --output build/native-ext2-dir-emit-batch-saved
```

The corresponding Make targets are `native-ext2-dir-emit-batch` and `native-ext2-dir-emit-batch-verify`. Compiler and output paths are configurable through `tools/ext2_dir_emit_batch.mk`.

The retained reports bind their original absolute source, tool and output paths. Replaying those reports requires restoring the archive at its declared original roots and retaining the qualified host tool identities. A fresh run at another location produces new receipts. Saved replay establishes reexecution of the retained source-derived call stream; it is not a theorem authenticating an arbitrary report author.

`validation/native-ext2-dir-emit-batch-20261222/summary.json` lists actual commands, source and tool identities, separate execution counts, original report identities and the complete raw archive. Its readback records cover every archive member's bytes, mode and inventory. Historical source-only or compile-only checkpoints are not rewritten as native PASS evidence.
