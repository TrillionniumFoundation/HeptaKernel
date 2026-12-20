# Native getrusage evidence — December 20, 2026

This record covers the mapped-page and captured-frame HIA components added in
[`e14bd3bb`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/e14bd3bbf1f55c57013f26119e466cf614da4cbe)
and
[`a97ddd07`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/a97ddd07fa216aa7f40e1cb0aaee71d05e5fdd3a).
The full Linux rewrite remains **HOLD**. This evidence does not activate the
default kernel's syscall 98 or supply live scheduler accounting.

## Completed native builds and Linux comparisons

| Evidence | Completed result |
| --- | --- |
| Mapped native build | 3 complete objects, 7 ABI records, 5 exports, 2 relocations, 97 frozen source inputs |
| Frame native build | 4 complete objects, 9 ABI records, 6 exports, 3 relocations, 107 frozen source inputs |
| Mapped exported-graph stack | Maximum required 29,152 of 65,536 bytes, retaining the original three-times-plus-reserve policy |
| Frame exported-graph stack | Maximum required 37,504 of 65,536 bytes under the same policy |
| Executing-host Linux reference | 21 actual Linux `getrusage` calls |
| Mapped HIA/Linux comparison | 54 HIA entries: 45 complete copyouts and 9 selector refusals |
| Frame HIA/Linux comparison | 72 HIA entries: 51 complete copyouts, 11 published `EINVAL` results, 10 unsupported-number dispositions |
| New Linux calls in frame comparison | 0; the frame comparison reuses the saved mapper/Linux corpus |
| Guest executions | 0 |

Both native builds preserve their original complete objects, linked text,
metadata, declared relocation bindings and complete exported call graphs.
The comparisons retain full root buffers and guards. The frame comparison
checks the captured register mapping and that handled publication changes
only raw RAX. Independent saved readback of both comparison reports passed
without adding executions.

The separate 409-entry mapped campaign and 231-entry frame campaign are still
running at this archive boundary. Their totals are planned and receive no
completed-campaign credit here.

## Archived bytes and provenance

The [reference archive](references/evidence.tar.xz),
[member manifest](references/manifest.json), and
[archive readback receipt](references/archive-receipt.json) preserve all four
completed build/comparison directories and the complete original core and
disjoint compiler producer directories. Every retained file is recorded by
its original absolute path, archive member path, size and SHA256. The
packager independently reads every compressed member back before issuing
its receipt. Packaging adds no subject executions.

The source closure includes both current-input identities and saved source
bytes. It binds the exact 144-byte record construction, supplied accounting,
page bounds, frame adapter, planner/oracle and test implementation used by
these observations. The compiler chain retains the unchanged released
profiles and original producer identities.

The archive keeps original reports byte-for-byte. Its `original/` prefix
prevents automatic extraction onto their absolute paths. Read-only archive
inspection can occur anywhere. Running the existing strict saved verifiers
requires restoring the declared paths in a disposable environment, the exact
bound repository inputs, and the original host runtime. The Python binary,
binutils binaries, shared libraries and Python standard library are not
bundled; their binary identities remain in the native reports. This archive
is therefore an observation-and-source custody package, not a standalone
portable runtime image.

Fresh rebuilding is specified by
[the mapped workflow](../../.github/workflows/native-task-getrusage-mapped-copyout.yml)
and [the frame workflow](../../.github/workflows/native-task-getrusage-frame.yml).
Those workflows obtain the pinned Hepta source revisions, reproduce the
released compiler profiles, compile and admit each graph, execute the
campaigns and Linux comparisons, and reread saved reports. A queued workflow
does not count as a completed rebuild.

## Exact saved readback commands

After the original declared paths and environment are restored, the two
completed comparison records are checked by:

```sh
python3 -I -S -B tests/test_task_getrusage_mapped_linux_reference.py \
  --verify-only /tmp/heptakernel-2d97/getrusage-mapped-linux-r1/report.json
python3 -I -S -B tests/test_task_getrusage_frame_linux_reference.py \
  --verify-only /tmp/heptakernel-2d97/getrusage-frame-linux-r1/report.json
```

The archive was produced with:

```sh
python3 -I -S -B tools/pack_task_getrusage_evidence.py \
  --build-root /tmp/heptakernel-2d97 \
  --toolchain-root /workspace/scratch/b6936f99c499/kernel-native-toolchains \
  --output validation/task-getrusage-native-20261220/references \
  --stage references
```

## Remaining kernel integration

The caller must still authenticate current-task authority, coherent SELF,
reaped-CHILDREN and THREAD samples, root ownership and the admitted mapping.
The default syscall route, its exact integrated stack, actual hardware frame
provenance and fresh guest execution remain open. Existing supplied-value
arithmetic and timer ticks do not establish these prerequisites.

See the [integration status](../../docs/native-task-getrusage-integration-status.md)
for the exact default-runtime seam and whole-rewrite obligations. Neither
the 17 system gates nor the 422 syscall and 347 source-family obligations
are closed by this component archive.
