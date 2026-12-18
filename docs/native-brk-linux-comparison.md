# Reproduce the brk same-plan Linux comparison

The Linux comparison consumes an existing qualified HIA guest report and an
existing qualified pinned Linux reference report. It runs the HIA input-only
plans on the host and on pinned Linux 7.3.4, then compares their actual return
values and memory observations with the saved HIA traces. The Make entry does
not rebuild the HIA native graph or start new HIA guests.

Use a HIA guest report produced from the exact source graph being qualified.
The helper rereads that report's original source and artifacts. Supplying an
older report does not qualify the current checkout. The selected Linux report
must pass its original saved verifier and identify the pinned kernel, config,
tools and source repository; a JSON file that merely says PASS is insufficient.

## Fresh comparison

Run from the repository root after the HIA campaign has completed:

~~~sh
make test-linux-brk-coordinator \
  DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT=/absolute/hia-guest/report.json \
  DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE=/absolute/qualified-linux/report.json \
  DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT=/absolute/new-linux-comparison \
  QEMU=/absolute/path/to/qualified-qemu
~~~

The output directory must not exist. Existing directories, files and symbolic
links are refused before the helper runs. The helper also rejects an output
inside either input report directory. It preserves a failed campaign in its
own new directory; select a different output for any later attempt.

The HIA and selected Linux reports must already exist and remain readable at
their recorded paths. Their source trees, tools, kernel/configuration and raw
artifacts must also remain available for strict verification. The fresh
target does not create or regenerate either input. Missing parameters and
unreadable report paths produce a named Make error before execution.

The exact retained helper CLI is:

~~~sh
python3 -I -S -B tests/linux_brk_coordinator_history_reference.py \
  --hia-report /absolute/hia-guest/report.json \
  --linux-reference /absolute/qualified-linux/report.json \
  --qemu /absolute/path/to/qualified-qemu \
  --output /absolute/new-linux-comparison
~~~

The helper accepts the pinned QEMU binary directly or the pinned wrapper.
Binary SHA-256 is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`;
wrapper SHA-256 is
`ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6`.
Using a path to some other executable does not bypass those identity checks.

| Make variable | Default or requirement |
|---|---|
| `DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT` | `$(DISK_INIT_BRK_COORDINATOR_GUEST_OUTPUT)/report.json` |
| `DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE` | No default; explicitly supply the qualified selected reference report |
| `DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT` | `build/brk-coordinator-linux`; must be new |
| `DISK_INIT_BRK_COORDINATOR_LINUX_REPORT` | `$(DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT)/report.json`; used by saved verification |
| `QEMU` | Supply the absolute qualified launcher or binary path for a fresh campaign |
| `PYTHON` | Existing repository setting, normally `python3`; assertions must remain enabled |

The successful campaign contains two host histories and four pinned Linux
boots, one for each cold/retained-anon history on PC/Q35. The host executes
47 target brk calls plus two setup queries. The pinned boots execute
94 target calls plus four setup queries and observe eight actual SIGSEGV
faults. The retained observer receives requests only. It never consumes
expected returns or memory contents.

The comparison checks raw return offsets, complete user buffers, all live
heap pages and retained anonymous bytes against the original HIA history.
Only heap/mmap address bases are normalized. It does not equate resource
limits: the HIA pool has 32 physical pages including six initial claims and
zero or two retained anonymous pages; Linux uses actual ELF data size plus
32 additional pages as RLIMIT_DATA. Both histories refuse the authored
64-page request, without claiming equal exhaustion thresholds.

## Verify saved evidence

~~~sh
make verify-linux-brk-coordinator \
  DISK_INIT_BRK_COORDINATOR_LINUX_REPORT=/absolute/linux-comparison/report.json
~~~

This target has no dependency on the fresh target. It rereads the exact
sources, tool identities, reports, raw host/pinned observations, logs,
snapshots and artifact manifest. It also reruns the original selected
reference's saved verifier in a fresh Python process. It does not compile the
observer or start host observation histories, Linux boots or HIA guests.
Fresh-run variables are not needed; the saved report records its dependencies.

To inspect the unchanged CLI or print a Make plan without running a campaign:

~~~sh
python3 -I -S -B tests/linux_brk_coordinator_history_reference.py --help
make --just-print test-linux-brk-coordinator \
  DISK_INIT_BRK_COORDINATOR_LINUX_REFERENCE=/absolute/qualified-linux/report.json \
  DISK_INIT_BRK_COORDINATOR_LINUX_HIA_REPORT=/absolute/hia-guest/report.json \
  DISK_INIT_BRK_COORDINATOR_LINUX_OUTPUT=/absolute/new-linux-comparison \
  QEMU=/absolute/path/to/qualified-qemu
make --just-print verify-linux-brk-coordinator \
  DISK_INIT_BRK_COORDINATOR_LINUX_REPORT=/absolute/linux-comparison/report.json
~~~

A Make dry-run prints the parameter guards; it does not evaluate them or
prove that an input report is qualified. Help, dry-run and missing-parameter
checks are entry-point verification, not another Linux or HIA campaign.

## Original Linux02 provenance

The completed Linux02 campaign belongs to source checkpoint
`e02f5003b59ed00dbcacf84afdd6e546d3ae7449` and actual job
`1a286cf7875-774e-3dea`. It consumed the four HIA guest03 observations from
`23d7cc386a4e68c3764e057e0a5c3f048875eece`. The helper algorithm and those
source identities are unchanged by this Make entry.

The original Linux report is Git blob
`13e5cde2fa4ed28c429e716ea379230309b2bcbd`, 691,910 bytes, SHA-256
`ba4d5916cf1f8f471c53955302ee3c1e46cb31fe1625430315e9206d4c7b8375`.
The complete original Linux01 failure and Linux02 success are retained in
[linux-same-history-originals.tar.gz](../validation/brk-coordinator-20261217/linux-same-history-originals.tar.gz),
Git blob `faecd1056da60e3810796bbd9155eec398aeebd6`.
The old failure and the unique completion-line correction remain recorded.

The selected baseline was
`/data/heptakernel-284970-build/native105-8d254b2dcefd/output/linux-ofd-reference105/report.json`,
4,801,658 bytes, SHA-256
`f973795bcaf3c87388d4a993ea4a679b17f096505e51f7bd6c4869dabb45e89b`.
Its source repository remains
`/data/heptakernel-284970-build/native105-8d254b2dcefd/source`.
The helper loads that original repository's saved verifier in a separate
Python process. It does not rebase or rewrite the selected report.

The original launcher was
`/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu`.
Linux02 used a new task directory with these read-only namespace rules:

- Mount the existing filesystem read-only using `--ro-bind / /`, with `--dev /dev`.
- Bind only the new task directory writable, then bind its staged source
  directory read-only over itself.
- Mount the original Python release binary and standard library read-only
  from `/data/heptakernel-284970-build/python312-original-release-001/root`
  to `/usr/bin/python3.12` and `/usr/lib/python3.12`.
- Unset `LD_LIBRARY_PATH` and `LD_PRELOAD`; set
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `TMPDIR` to the new task's scratch
  directory; run the driver with `/usr/bin/python3 -I -S -B`.

The original absolute report/source/tool paths were visible through the
read-only root; no old canonical build-directory overlay was added.
The exact original request is Git blob
`0d4d3c08ccc3ba493d8ce695df65886c15bb7068`; bootstrap
`22962e7b357efa3c4c466a583ab6b7db0fa197f7`; driver
`a6c9239aa9ebe40df98521eff3dd487b6d939e2a`.

These component results do not install default syscall12 or close full Linux
acceptance. The new Make targets preserve that boundary and all original
observation and verification assertions.
