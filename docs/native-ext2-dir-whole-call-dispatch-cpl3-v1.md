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

The subsequent complete campaign stopped in a proof subprocess with exit -9
and empty diagnostic output. It did not produce a complete matrix result.
Full-campaign qualification remains pending.

## Evidence persistence and completion

The local executor disconnected again before these raw outputs could be saved
outside temporary storage. Exact source blobs were separately preserved.
A fresh hosted full campaign, independent saved replay and retained raw
artifacts are required for a durable complete result. Missing raw traces must
not be synthesized from the counts above.

These component and fixture results do not install the dispatcher into the
default production runtime. Full Linux acceptance remains **HOLD**.
