# Complete FIONBIO106 object and whole-image proof evidence

This checkpoint preserves actual component execution on the unchanged 105 native objects plus the independently compiled FIONBIO object. Both ELF64 and ELF32 were freshly linked in an isolated directory. The three new strict binding entrypoints accepted the full106 inventory; all original105 results remained exactly equal. Fifteen negative controls were actually refused.

The complete 106 image then passed physical binding, syscall-exit-stack, boot-stack and fault-stack analysis. The fixed stack policies and every old105 checker remain unchanged. This is executable-image analysis and component binding evidence. It contains zero new native subject calls, zero privileged host executions and zero guest boots. It does not qualify the later fresh106 runtime build or promote any default acceptance flag.

## Exact results

- Binding job: `1a2862ac15b-774e-347d`, successful, stderr empty.
- Binding function invocations: original105 4, candidate105 4, candidate106 6.
- User-view metadata: object indices 75, 103, 105; offsets 0, 6432, 7744; sizes 6432, 1312, 1632; total 9376 bytes.
- Whole-image proof job: `1a286393c10-774e-3539`, successful, all four proofs saved and reread.
- Boot requirement: 65056 bytes within the unchanged 65536-byte reservation.
- Fault requirement: 16048 bytes within the unchanged 16384-byte reservation.
- Read-only archive job: `1a2865604f7-774e-370a`, successful; 430 members and 68834312 uncompressed bytes checked.

The first canonical-mount attempt failed before any driver or linker execution and is retained under `binding-v1`. The first complete stack run passed physical binding and then failed its exact TLS continuation expectation; boot and fault checks did not run in that attempt. Its entire archive is retained.

The new106 checker alone was corrected from a short JE/31-byte guard to the exact observed near JE/35-byte guard. Both real ELF formats contain `0f8480000000` at address 1050050, targeting `nonblock_begin_arguments_site` at 1050184. The correction does not admit alternative encodings or relax the target. The root integrated it at `94056ce962519c1dafe978e1f77e684b0e3e4241`.

## Preservation and reproduction

`receipt.json` and the original reports state the scope and exact source identities. `transport-index.json` binds five complete files to 172 immutable Git JSON blobs. Every chunk was fetched back from Git and compared byte for byte; all five files were reassembled and matched their original SHA-256 values. The original archive files were independently reopened and every tar member was hashed against the original embedded manifest. Transient SSH failures are retained separately.

The binding archive includes both complete106 ELFs, both retained105 ELFs, all106 raw objects, complete source snapshots, original105 and FIONBIO component reports, both complete metadata inventories, full native rows, symbols, executable binding, all positive and negative proof results, and command output. The failed and successful stack archives include the complete original/new source freezes, exact inputs, all raw proof JSON, request/start/result records and failure traceback.

To restore the byte-identical archives in a new directory:

```sh
python3 restore_artifacts.py --evidence-dir /path/to/real-components --output-dir /fresh/restored106
```

The supplied restoration script verifies chunk Git identities, file versions, byte offsets, chunk and complete-file SHA-256, exact archive member sets and every member hash before writing the five recovered files. It does not extract or execute native binaries, rerun a kernel, or rewrite original report paths. The script itself is provided as source and has not been executed in this checkpoint; the archive audit described above is a separate actual readback.

All original source/report paths remain recorded. The explicit read-only source aliases are preserved; no component report was rebased to impersonate a different source root. Full Linux acceptance remains HOLD.
