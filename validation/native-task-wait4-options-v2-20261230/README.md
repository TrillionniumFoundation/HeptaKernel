# Normal-child wait4 options: complete original evidence

This batch implements `src/task_wait4_plan_v2.hepta`, an additive ordinary HIA
adapter accepting all 64 Linux-valid options combinations for the existing
normal SIGCHLD-child ledger. It preserves the original terminal/wait owner
and v1 implementation.

## Actual execution

| Campaign | Observed count |
| --- | ---: |
| Ordinary native HIA calls, all roots and mapping canaries checked | 4,548 |
| Native HIA calls using the actual Linux oracle's raw PID/options and identities | 576 |
| Native shape refusals with all payload pages inaccessible | 15 |
| Total production native HIA calls | **5,139** |
| Separately compiled incorrect-implementation calls, all detected | **4** |
| Actual raw Linux wait4 subject calls | **576** |
| Actual fork children | 576 |
| waitid WNOWAIT observations establishing a waitable child | 384 |
| Subsequent waitpid calls cleaning up unconsumed children | 384 |

The Linux comparison ran on Linux x86-64, release `6.18.64`. It is a recorded
host comparison; no new pinned-Linux guest was booted. The 576 Linux records
were produced once and then consumed by the native campaign. The saved reader
does not add those counts again.

Each correct source was compiled twice with an empty PATH and identical
outputs. The complete two-object graph has six ordinary ABI records and one
external relocation; it passes the unchanged capacity-24 native admission
gate. The original terminal/wait object remains
`dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb`.

The complete native caller requires **30,064 / 65,536 stack bytes** under the
original three-times-demand-plus-reserve policy. All five graph exports pass;
the largest is the unchanged consume provider at **32,752 / 65,536 bytes**.
The observer checks complete emitted objects, linked text, ABI metadata and
loaded text, including the sole declared external relocation.

The four recompiled incorrect variants omit the clone filter, fail to let
`__WALL` override `__WCLONE`, drop WNOHANG, or fail to truncate raw PID bits.
Every variant passes original admission before its semantic difference is
observed; none receives production success credit.

## Durable artifacts and saved replay

`raw-evidence.tar.xz` contains the complete original native campaign, 178 frozen
source inputs, all compiler outputs and object copies, loaded libraries,
admission records, complete ordinary observations, protected-call results,
all four incorrect variants, the original Linux oracle assembly/library and
records, plus the saved reader. The separately retained compilation preflight
is marked as such and adds no native subject calls. Python bytecode caches
are omitted. `manifest.json` binds every retained file's bytes and captured
mode. `summary.json` gives the exact source/object identities and counts.

The saved reader reconstructs all 5,124 ordinary/comparison observations,
checks all 15 inaccessible-shape records, rechecks every incorrect variant,
validates the 576 Linux records and verifies the complete native bindings.
It invokes the original static objdump decoder for five complete graphs and
recomputes their original stack bounds. The successful `replay.json` records
zero new HIA compilations, zero HIA calls, zero target-library loads, zero
Linux wait4 calls and zero guest executions.

After verifying the archive against `manifest.json`, extract into a fresh
directory and run:

```sh
python3 reader/replay_task_wait4_plan_v2.py run/report.json
```

The decoder must match the original recorded objdump identity. The original
ordinary Core/Disjoint compiler identities remain in the native report; their
released capsule is at
`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`.

## Integration status

The new adapter produces an original canonical wait plan. It performs no
actual child creation, logical event publication/consumption or user copyout.
The fixed ledger's normal child is excluded by `__WCLONE` unless `__WALL` is
also set. Normal terminal events remain eligible with WUNTRACED/WCONTINUED.
The single-thread parent's child remains eligible with `__WNOTHREAD`.

Default-runtime routing, process groups, clone children, stopped/continued
events, thread groups and scheduler wakeup remain separate implementation
work. This batch executes zero privileged operations and zero guests and
does not mark any whole-Linux acceptance gate complete.
