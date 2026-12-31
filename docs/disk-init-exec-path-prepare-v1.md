# Owned pathname capture to private exec preparation, version 1

`native_disk_init_exec_path_prepare_v1` closes the source-level handoff between
owned pathname capture and the existing private exec preparation adapter. One
HIA call captures the pathname, selects a resident candidate, captures argv and
envp, then passes that call's complete return value and immutable binding to
`native_disk_init_exec_capture_prepare_v1`.

The generated source contains the complete 19-function pathname capture owner
under private names plus one new wrapper. The author checks a byte-for-byte
inverse to the complete original source, including its original header and
imports. The existing capture and prepare sources are unchanged. The only added
import is the ordinary prepare adapter; the privileged user-copy import remains
the original one.

## Interface and lifetime

```text
native_disk_init_exec_path_prepare_v1(
    raw: readbuf[160],
    context: readbuf[122880],
    workspace: mutbuf[522800]
) -> u64
```

This interface uses six machine argument words. The caller supplies all workspace
storage. The wrapper does not allocate a 522800-byte local stack buffer.

| Workspace offset | Bytes | Use |
| --- | ---: | --- |
| 0 | 132096 | Complete original pathname capture workspace |
| 0 | 131848 | Read-only binding passed to the original prepare adapter |
| 131848 | 248 | Captured pathname and capture-specific header, outside the old binding |
| 132096 | 390704 | Private prepare packet |

The raw frame, context, and workspace must have disjoint backing storage. The
caller must retain exclusive writable ownership of the workspace and stable
read ownership of the inputs throughout the call. Existing ownership-generation
and snapshot rules remain in effect; this wrapper adds no SMP synchronization.

The mutable capture loan ends before the wrapper creates the read-only binding
loan. The prepare packet occupies a disjoint range of the same allocation. Both
prepare loans end before any failure invalidation writes. There is no external
callback between capture and preparation and no caller-supplied saved capture
return. The full 64-bit current return passes directly to the old adapter without
a cast or truncation. The old adapter retains its current-status-first check,
complete capture/header/window checks, generation binding, and final packet
checks.

## READY ordering and errors

An incorrectly sized workspace returns `-EINVAL` without reading input bytes,
borrowing a range, or writing any workspace byte. After admitting an exactly
sized workspace, the wrapper clears three eight-byte READY words:

| Offset | READY owner |
| --- | --- |
| 123040 | Retained vector capture |
| 131912 | Pathname capture header |
| 132096 | Original private prepare packet at its new workspace offset |

The original capture then validates input sizes and syscall number. Its current
return always reaches the original prepare adapter, including negative returns.
The adapter propagates an error before admitting its packet. A successful
capture leaves its two original READY words; successful preparation retains the
original compact provider's READY-last publication and the adapter's full
postchecks. The new wrapper performs no writes after successful preparation.

On any nonzero prepare return, the wrapper clears all three READY words again.
Negative returns preserve their complete unsigned 64-bit two's-complement
representation. Unexpected positive returns become `-EIO`. Raw frame and context
are read-only. Private scratch can change on failure; a rollback of all workspace
bytes is not part of this interface.

## Executed checks

The source author reproduced the exact generated HIA and ABI, checked all four
pinned input files, verified the complete 19-function source inverse, and checked
the function/import inventories. The new source has 20 functions and four
imports.

The source/data-flow checker completed nine test groups with 35 behavioral cases.
It reads the actual generated wrapper and the retained eight-byte word writer
and evaluates that restricted instruction subset over Python-owned byte arrays.
The capture and prepare boundaries are explicit Python models. Those models
observe the same workspace allocation, full current status, read-only binding,
disjoint packet, initial invalidation, and loan lifetimes. Cases cover exact
output rejection, malformed input extents, success ordering, negative and
positive 64-bit statuses, and stale READY invalidation after preparation failure.

The first checker invocation had one failing test because its mutation targeted
a wrapper constant outside the retained-source inverse. The test was corrected
to mutate the private capture function. Its original checker, full failing
report, and streams remain in the evidence archive. No source implementation
change was needed for that checker error.

These checks executed zero compiler invocations, generated library loads, native
subject calls, physical copies, and guests. The evidence is in
`validation/exec-path-prepare-source-v1-20261231/`.

## Reproduce source and data-flow checks

From the repository root:

```bash
python3 -I -S -B tools/author_disk_init_exec_path_prepare_v1.py
python3 -I -S -B tests/test_disk_init_exec_path_prepare_source_v1.py --output /tmp/exec-path-prepare-source-fresh.json
```

The report path must be absent. The author defaults to checking the committed
generated files. `--write` is restricted to first creation of absent output
files, so it does not overwrite frozen sources.

## Remaining qualification

The entire joined graph still needs actual compilation and ABI/relocation
binding against its original providers. The new wrapper adds a stack frame;
the complete joined graph requires an independent stack bound. The earlier
capture-only graph and the earlier ordinary prepare graph do not qualify this
combination. Existing default stack capacity has not been changed.

Actual owned physical-copy transport and native/guest qualification have not
executed for this new wrapper. It produces a private packet; it does not publish
a live image, replace page tables, switch address spaces, adopt a default
callback, or establish general `execve` compatibility. `runtime_qualified` and
`default_runtime_adopted` remain false, and full Linux acceptance remains `HOLD`.
