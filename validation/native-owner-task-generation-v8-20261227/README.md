# Native second task lifetime v8 — retained execution

The accepted campaign initializes fresh HIA task frames on v7-recycled pages,
executes both new tasks through real IRQ/IRET, retires the fresh owner, and
scrubs the same eight physical pages to allocator generation 3. The original
owner remains tombstoned with its exhausted epoch unchanged.

| Evidence | Accepted result |
| --- | ---: |
| Actual owner compiler processes | 6 |
| Actual QEMU guests | 6: native and two refusals on PC and Q35 |
| Actual APIC timer IRQs | 64 |
| Actual second-lifetime IRQs | 16 |
| Rehashed semantic reader corruptions rejected | 16 |
| Original-path and relocated saved replay | Both exit 0 |

The scheduler, restore and RF IRQ providers are retained original objects;
their historical compilations are not counted as new executions. Refusal
cases pass the wrong allocator generation or a nonzero fresh epoch and execute
no second lifetime. The positive guests each reclaim all eight body pages
twice. This is a bounded BSP result, not default-runtime scheduling or Linux
equivalence.

## Complete archive and replay

`native-x86-owner-task-generation-v8-evidence.tar.xz` contains 611 files,
including the exact source closure, successful campaign, original compiler
and provider dependencies, and separately retained earlier failed attempts.

- Bytes: **706,728**.
- SHA-256: `7b49b46185e07b3d8911fe713e6f71bce32e8ddf96344e9faeba6da9c66559a3`.
- Accepted report SHA-256: `fe2501d38de86a054c4e9d2c41eca20caf46865d3e11daec3d56c75b67710958`.

Extract into a new private directory and run its root replay script:

```sh
mkdir /absolute/path/to/v8-replay
tar -xJf native-x86-owner-task-generation-v8-evidence.tar.xz -C /absolute/path/to/v8-replay
python3 /absolute/path/to/v8-replay/replay.py
```

Replay needs Python and `nm`. It validates every archived member and resolves
the report's original absolute paths to archived bytes without rewriting the
report. It starts zero new HIA compiler processes and zero guests. The replay
summary's compiler/guest totals describe the retained original executions.

The original ai395 accepted report is
`/home/qq/hka51f-owner-v8-r1/campaign7/report.json`; the exact execution source
closure is `/home/qq/hka51f-owner-v8-r1/final-repo`. `probe3` retains actual
second task execution followed by failed second detach. `probe4` retains
complete second teardown with the initial GDT-accessed-bit reader failure.
Other earlier diagnostic failures remain separate from accepted totals.

[receipt.json](receipt.json) binds source identities, original paths, accepted
counts, the archive and the report. The implementation and its precise scope
are documented in
[native-x86-owner-task-generation-v8.md](../../docs/native-x86-owner-task-generation-v8.md).
