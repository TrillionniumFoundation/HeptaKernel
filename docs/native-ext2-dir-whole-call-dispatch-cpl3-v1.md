# Single HIA whole-call directory dispatcher: CPL3 integration

The new fixture reaches `native_ext2_dir_whole_call_dispatch_v1` through a real
CPL3 syscall entry and returns to the user. The HIA dispatcher owns the
probe/copy/replay progression inside one outer native call. The supervisor
fixture no longer chooses each internal filesystem stage.

## Preserved source and native contracts

The source author derives eight harness files from exact Git-blob-bound
predecessors at `41718248503e3548634a5700f6c0de461a978c29`.
The original files are unchanged. Every replacement has an exact match count;
the author checks complete derived files and parses generated Python.

The complete ordinary linked graph has eleven objects. The CPL3 fixture adds
the existing privileged entry and return components for a fifteen-object image.
The dispatcher compiled twice to the same 127,800-byte ELF, SHA-256
`ab8a0f76827e810610f563f2bba5f530d0e355c0b72cabca524837b4a5dc2150`.
Its original saved native-build reader passed.

The contiguous context combines the original 122,880-byte system root and
160-byte raw syscall frame into 123,040 bytes with outer guards. The existing
owner, paging, device, user-return, loaded-text and full-image stack checks
remain active. The syscall stack retains its 262,144-byte allocation.

The observer compares complete roots after each captured outer return.
Its internal transition model predicts expected bytes and final cookies;
modeled probe/replay steps are not counted as observed native calls.

## Observed local execution

A fresh cohort completed 24 ordinary compilations and ten entry compilations.
Ten model preflights passed with zero native calls and zero guest executions.

The whole-129-records smoke case ran on PC and Q35:

| Observation | Actual local result |
| --- | ---: |
| Guest boots | 2 |
| Normal outer native returns | 12 |
| Native sector reads | 8,196 |
| Saved trace mutation controls rejected | 30 |

The mutation controls reread the PC trace, including six normal native returns,
without new native or guest execution. They test the saved semantic observer;
they are not native provider fault-injection results.

The subsequent local complete campaign stopped in a proof subprocess with exit
-9 and empty diagnostic output. It did not produce a complete matrix result.
The later hosted campaign below supersedes that pending local campaign status.

## Evidence persistence and completion

The local executor disconnected again before these raw outputs could be saved
outside temporary storage. Exact source blobs were separately preserved.
The local outputs are not reconstructed. A later hosted campaign supplied new
execution and retained evidence, as recorded below.

## Later hosted full campaign

[GitHub Actions run 53254274511](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53254274511)
succeeded at commit `0cbecb5303f7c71fa753899608c1aaa88aac26b2`.
The earlier run `53252304667` had failed at the graph stage because the restored
Core compiler lacked its original bootstrap receipt. The follow-up commit
restored that receipt; it did not disable the source or graph validator.

The successful job `164918436804` passed the toolchain restore/readback, QEMU
restore/readback, entry, graph, native, saved replay, mutation controls and final
readback stages. Its complete PC/Q35 matrix ran 20 actual guests, observed 144
normal outer native returns, and rejected all 30 saved-trace mutation controls.
The archive readback checked 6,073 retained members.

The retained artifact is `directory-dispatch-cpl3-53254274511-1`, GitHub artifact
ID `18448891320`, 137,939,917 bytes, SHA-256
`2c6c09d48a058c10e02a7b1d5dc882f1b8d641ff683f40827a56ba6184890cea`.
Its advertised retention expires on 2027-02-01. These are fresh hosted results;
the earlier lost local outputs remain unavailable.

This closes the standalone full-matrix qualification described above. The image
still uses the fixture's original directory ownership arrangement. It does not
combine the separate 327-page owner-v2 admission and lease with real CPL3 calls,
and it does not install the dispatcher into the default production runtime.
Full Linux acceptance remains **HOLD**.
