# Ordinary routed regular read/pread CI driver

This driver qualifies the versioned ordinary graph in
`tests/ext2_regular_fd_read_dispatch_v1_enumeration_build_support.py`
and the host observer in
`tests/test_ext2_regular_fd_read_dispatch_v1_enumeration.py`.
It restores the original qualified Core, Views, and Disjoint tools, builds a
fresh seven-object graph, runs the retained host matrix, and independently
checks its saved observations. It does not implement a user-pointer copy,
a privileged entry, a guest boot, or default runtime adoption.

## Reproducible entry points

Run from a clean, committed checkout containing this driver and its complete
inputs. Output paths must be absolute, canonical, fresh, and outside the source
tree. All Python entry points require isolated mode, no site initialization,
no bytecode writes, and enabled assertions.

```sh
python3 -I -S -B tools/run_ext2_regular_fd_read_dispatch_v1_ci.py \
  --output /absolute/fresh/regular-read-dispatch-ci
```

The driver creates its private temporary directory beneath that output and
binds the actual Git HEAD and all input blobs before and after execution.
It refuses tracked source changes. It does not accept a prebuilt subject graph.

To restore only the same original compiler capsule into a fresh directory:

```sh
python3 -I -S -B tools/run_ext2_regular_fd_read_dispatch_v1_ci.py \
  --restore-tools --output /absolute/fresh/regular-read-tools
```

To preserve an existing completed or failed output after its process stops:

```sh
python3 -I -S -B tools/run_ext2_regular_fd_read_dispatch_v1_ci.py \
  --archive-only --output /absolute/existing/regular-read-dispatch-ci
```

Archiving reads every original file and compares the complete archive member
inventory, bytes, modes, SHA-256, and Git blob identities. An archive integrity
PASS retains the original campaign status, including FAIL. It is not an
execution PASS.

The existing Make entry points remain documented in
[native-ext2-regular-fd-read-dispatch-v1-build.md](native-ext2-regular-fd-read-dispatch-v1-build.md)
and implemented by `tools/ext2_regular_fd_read_dispatch_v1.mk`.
The ordinary workflow
`.github/workflows/native-ext2-regular-fd-read-dispatch-v1.yml` runs this driver
on matching main pushes and pull requests. Its path filters contain every
declared CI input and the workflow itself. It uses read-only repository
permissions and preserves available evidence on failure. There is no manual
dispatch trigger. The prior
`.github/workflows/native-ext2-dir-fd-stat-enumeration-v1.yml` remains an explicit
historical input; both complete workflow sources belong to the captured
input set. The Make fragment and build guide remain unchanged.

## Ordered commands and boundaries

| Stage | Original command or mode | Per-stage limit |
| --- | --- | ---: |
| author | `tools/author_ext2_regular_fd_read_dispatch_v1.py --check` | 120 s |
| author-controls | `tests/test_author_ext2_regular_fd_read_dispatch_v1.py` | 180 s |
| dispatch-model-controls | `tests/test_ext2_regular_fd_read_dispatch_v1_models.py` | 180 s |
| ci-controls | `tests/test_ext2_regular_fd_read_dispatch_v1_ci.py` | 180 s |
| source | original host observer, `--source-only` | 600 s |
| restore | this driver, `--restore-tools` | 300 s |
| build | original graph CLI with explicit Core, Views, Disjoint paths | 1,800 s |
| native | original host observer, `--graph-report` | 1,200 s |
| saved | original host observer, `--verify-only` | 1,200 s |

Every command retains its exact argv, working directory, relevant environment,
start and finish times, exit status, timeout status, stdout, and stderr.
The inherited process helper waits without reaping the process-group leader,
cleans the owned group on every completion path, then preserves the original
exit status. A nonzero result, a timeout, or interruption stops the campaign;
the existing completed stages and partial streams remain in the output.

The 43 compiler qualification files are restored from the exact published
`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`
capsule: archive Git blob
`80b0ef4362e58cc75be8f16df94a1372619813a6`, manifest Git blob
`92bbe207a968bea69c968d68a54f0bc8a2675d80`.
The restorer reads all 455 regular members, all 21,021,422 payload bytes, and
then runs the original read-only qualifier APIs. It performs no bootstrap and
does not promote the capsule's historical subject objects into the new graph.

## Exact report contract

The new graph must report seven objects, 18 ABI records, seven relocations,
11 unique exports, and 5,984 metadata bytes. The read dispatcher must bind the
unique `native_ext2_regular_read_owner_v1` provider; the read provider has no
external imports. All six non-owner roles retain their declared contracts.

A fresh successful graph has 15 HIA compiler processes, including the original
Core gate build, and one ordinary admission-gate call. It has no subject load
or subject call. Every declared export must have a complete passing stack
analysis under the unchanged formula:

```text
required = 3 * (complete_body_bound + 8) + 4096 <= 65536
```

The eight bytes represent the external call return address. This is a
standalone ordinary stack policy, not a resident kernel placement proof.

The host reports must agree on the full independent model and qualification
contract. The source-only report has zero subject calls and no library load.
Its source set must be a strict subset of the actual native source set.
The native and saved reports must have identical complete source sets and
exact graph/native report receipts. Source counts are measured from those
reports; they are not replaced by a fixed guessed total.

| Native cohort | Retained flows | Calls in retained flows | Other model-established calls |
| --- | ---: | ---: | ---: |
| Directory lifecycle | 11 | 401 | 108 |
| Explicit regular inode lifecycle | 2 | 42 | 181 |
| Typed regular seek lifecycle | 2 | 48 | 152 |
| Routed regular read/pread lifecycle | 2 | 48 | 689 |
| Compact directory error matrix | 0 | 0 | 135 |
| Total | 17 | 539 | 1,265 |

The total is 1,804 returned native calls and 47 explicitly synthetic observer
controls. The native entry counts are dispatcher 1,468, init 18, directory open
37, regular open 92, probe 98, and replay 91. These are requirements for a new
successful run; defining them in this source does not execute that run.

Only the eleven directory flows assert a complete shared directory walk.
The two regular, two seek, and two read flows retain their distinct model
summaries, immutable image identity, FRESH protocol, and four continuous
allocations. Every retained call checks full image, owner, system, output,
and guards through the original host observer. CI also checks ordered
per-flow summaries and totals.

The 181 regular golden calls include 179 explicit regular rows and two
versioned dispatcher refusals. No separate native credit is assigned to the
supplemental 215-case source suite. Model-established isolated states are not
reported as native initialization.

Read and pread are called through `native_ext2_dir_fd_dispatch`. There are
zero direct standalone read-provider entries. The two new read flows retain
23 original read/pread steps and 25 original owner setup calls. Their precise
caller patch contract is:

```text
INIT none; original read/pread 0:8+24:56; old setup 0:8+24:48
```

Those read calls use views 0, 1, and 3; the system allocation remains unchanged.
The seven explicitly versioned return differences remain bound to the same
replacement manifest in the model, qualification, and independent oracle.

The native loader controls retain three attempts, two successful library
loads, and one admitted load. Saved verification performs zero new loads or
subject calls. Each native or saved stage currently performs two read-only
graph-verification decoder processes; these are recorded separately from
HIA compilers and native subjects.

## Complete source capture without importing host observers

The CI driver reads the entire runner with Python AST. It collects its literal
`MODEL_INPUTS` assignment and all tuple additions, plus its literal
`MODEL_PINS` dictionary and every dictionary update, then applies the original
recursive local-import reader. It rejects unsupported declarations, duplicate
entries, traversal paths, and missing declared files.

The new pure cases, current adapter, and both old B8 observer and adapter are
mandatory literal inputs. The driver never imports those host observers while
constructing the closure; their persistent audit hooks do not run during CI
input discovery. The existing graph inputs, author, source tests, this driver,
this test file, this document, current Make fragment and build guide, historical
CI source and workflow, and compiler capsule are all captured explicitly.
There is no optional `exists()` fallback for required inputs.

The original 27,082-byte CI driver is pinned by Git blob
`11c531e7a315258a5f145675b39880d1bd4cc5a1`.
Fourteen complete original functions remain byte-identical, including the
tool restorer, member validation, process lifecycle, source snapshots, Git
binding, and CLI. Six functions have bounded changes for the graph/module,
static closure, stage plan, report contract, and campaign/archive schema.
Two new functions read literal model dependencies and validate distinct
lifecycle cohorts. The archive function changes only its report schema string.

## Offline controls and workflow envelope

`tests/test_ext2_regular_fd_read_dispatch_v1_ci.py` uses explicitly synthetic
report dictionaries to test admission boundaries. It rejects old 509- and
1,669-call reports presented as the new matrix, missing pure-case or B8 inputs,
wrong request patch scopes, direct provider credit, nonzero guest/privileged
counters, incorrect graph metadata, and an enlarged or arithmetically
inconsistent stack budget. It also retains complete archive/path/mode controls
and the original two ordinary Python nonzero/timeout process controls. These
controls are not native HIA, graph builds, or guest evidence.

The nine command budgets sum to 5,760 seconds. Six original Git commands add
at most 360 seconds, for 6,120 seconds (102 minutes) before orchestration
overhead. The historical 90-minute campaign step is therefore not a sufficient
outer bound for this new driver. The ordinary workflow uses
a 110-minute campaign step, a 20-minute always-run archive step, and a 140-minute
job, leaving ten minutes for checkout, setup, and artifact upload. Complete
offline source controls qualify this configuration separately from any
actual GitHub campaign result.

Actual run qualification belongs to immutable command/status/raw-stream
receipts. Previously completed native or saved batches retain their own
execution identity; they are not executions of this new CI driver.
