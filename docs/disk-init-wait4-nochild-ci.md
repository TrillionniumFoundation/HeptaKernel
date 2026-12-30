# Closed-image wait4 reproduction

The `Disk init wait4 no-child native and guest execution` workflow runs on relevant
pushes or explicit dispatch. It has no schedule and never cancels a previous run.
The production selector, original builders, observers and coverage ledger remain
unchanged.

`tools/run_disk_init_wait4_nochild_ci.py` reproduces all thirteen released compiler
profiles from the pinned Core and kernel checkouts. It verifies and copies the
exact 554-file original source domain to a separate baseline directory, runs the
unchanged runtime101 builder including both complete verifier calls, then appends
the separately compiled wait4 object. All original objects remain in order.

The baseline materializer uses eight explicit retained inputs: the original
runtime Make fragment and seven complete Python build helpers from
`0956416dfd9789696ed1ccac06ba23f29cd96f2f`. The helper
[manifest](../tests/fixtures/disk_init_wait4_nochild_original_sources/manifest.json)
binds each full original file to its Git blob, SHA256 and fixed source URL.
Every retained input must still match the existing 554-file closure before any
baseline file is copied. Current shared helpers can therefore use the newer
import-discovery implementation while this candidate reproduces its exact
original producer domain. The original closure digest and all qualification
requirements remain unchanged.

The nine stages after compiler reproduction are frame compilation, frame readback,
original101 build, candidate102 linking, candidate readback, host execution, host
readback, guest execution and guest readback. Each producer/verifier is an unchanged
isolated CLI. Commands retain stdout, stderr, exit status, arguments and timing.

Final admission requires 2,380 oracle calls and 484 actual predecessor/candidate
pairs (3,348 native calls), followed by 41 PC/Q35 boots with 212 actual syscall61
requests. It binds original/frame inputs to the image, host/guest to that same
image, and saved observations to this run's reports. Saved replay adds zero calls
or boots. These are required outcomes; adding the workflow does not execute them.

The 41-case campaign includes 28 retained a/b syscall workloads and six process
cases. Additional original cases, full owned-I/O caller vectors, the complete
82-target matrix and default promotion remain separate. Reports retain
`original_main_test_matrix_executed=false`, `default_runtime_integrated=false`,
and `full_linux_acceptance=HOLD`.

Tool preparation checks all 169 captured QEMU files, pinned ELF/wrapper identities,
sizes and modes, then performs version and paused PC/Q35 initialization checks.
The unchanged guest consumer rereads the complete bindings twice. System e2fsprogs
binds three actual ELF tools and all observed loader/library dependencies; portable
mode binds eleven payloads, the manifest, loader and three pinned wrappers.
Unknown/missing dependency rows, changed files and existing output directories fail.

```sh
python3 -I -S -B tools/run_disk_init_wait4_nochild_ci.py run \
  --core-root /absolute/path/to/pinned-core \
  --kernel-root /absolute/path/to/pinned-kernel \
  --output /absolute/path/to/new-run
python3 -I -S -B tools/run_disk_init_wait4_nochild_ci.py pack \
  --output /absolute/path/to/retained-run \
  --archive /absolute/path/to/new-evidence.tar.gz
```

Core is pinned to `f33d8da316de8fdf27b504371f1a5310997ff548`; kernel is pinned to
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The workflow installs exact QEMU packages.
Packing rereads every archived file, size, mode and internal link, preserving the
original run status. Failed packing triggers a raw-evidence upload. Restore source,
tool and output paths exactly before using the original saved verifiers.

Preparation passed 26 synthetic boundary tests and CI admission/archive logic
passed 12 synthetic tests. Actual tool checks accepted the restored 169-file QEMU
runtime and portable e2fsprogs 1.47.0; a separate system check bound e2fsprogs 1.47.2
and eight dependencies. These checks execute zero HIA subjects or guest code.
A hosted PASS requires the full run to reach `PASS_EXECUTED_AND_REPLAYED`.
