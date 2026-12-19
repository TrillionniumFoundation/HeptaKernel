# Scheduling the complete disk-init runtime matrix

The workflow [native-ext2-vfs-syscall.yml](../.github/workflows/native-ext2-vfs-syscall.yml)
retains all 82 standalone-runtime targets and their existing report aggregation.
It runs 64 controls and timing-sensitive targets serially, then runs 18 ordinary
guest suites with two make workers. The positional-provider check remains after
both stages. The job budget is 360 minutes.

## Observed budget failures

Two preceding complete-matrix attempts were cancelled after approximately 240
minutes: [run 50422014620, job 155574405177](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50422014620/job/155574405177)
at source `61aaef44a4035141cdaa0827238610fbf999b045`, and
[run 50431529743, job 155682632338](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50431529743/job/155682632338)
at source `1a7bf42373cdd91b23827df26b89025aebfc22af`.
Their last started matrix scripts were user-memory-claim and owned-iovec runtime,
respectively. Neither completed the complete-matrix aggregation gate.

Elapsed intervals between logged recipe starts show substantial runner variance:

| Stage | Earlier run, minutes | Later run, minutes |
| --- | ---: | ---: |
| Initial managed runtime build | 17.65 | 10.55 |
| Managed cache/readback test | 20.30 | 12.35 |
| Ordinary runtime guest suite | 10.72 | 6.45 |
| CR3 refusal suite | 19.05 | 11.62 |

The budget change allows for that observed variation. Two concurrent guest
suites can overlap independent work; their actual elapsed improvement must be
measured in the new remote run. No verifier invocation, guest case, negative
control, identity check, timeout within a test, or aggregation requirement was
removed to meet the budget.

## Shared input and output audit

Unique top-level output names alone do not establish safe concurrency. The
review followed the 82 recipe entry points, shared runtime verification, and
the helpers reached by the 18 selected guest suites.

| Path or operation | Write boundary and scheduling decision |
| --- | --- |
| `tools/ensure_disk_init_runtime.py` | Writes the managed cache lock, attempts and exposed links, and can publish a new revision. Each make invocation completes this shared prerequisite before any dependent guest. |
| `tests/test_disk_init_build_cache.py` | Reinvokes that wrapper against the shared cache and records before/after identities. It stays in the serial stage. |
| Native controls and binding mutations | Author copied candidates under each test's output. They remain serial, together with timer, PMM, execution/refusal and fault-sensitive guest controls. |
| `tools/build_disk_init_runtime.py::verify_runtime` | Reads source receipts, native objects and both ELF images. The reviewed call graph includes current callback-dispatch verification. Its stack decoder writes only `text.bin` inside a private `TemporaryDirectory`; objdump captures output. |
| Ordinary guest fixtures | Generate user modules, ext2 images, debugfs input, observations and logs under the target's private output tree. QEMU reads the shared kernel image and accesses only that target's fixture disk. QMP uses a private socket pair. |
| `tests/test_disk_init_pio_providers.py` | Request restoration concerns ctypes-owned memory, not replacement of shared provider files. This check still runs after the full matrix. |

The static verifier traversal covered 685 functions in 124 files; the guest
helper traversal covered 379 functions in 140 files, excluding the already
reviewed verifier. Manual path inspection supplemented that traversal for
subprocesses and helper arguments. These counts describe review coverage,
not executed tests or a formal proof of arbitrary future changes.

The concurrent group comprises ordinary and read-only runtime, process,
anonymous memory, mprotect, path-stat, newfstatat, usercopy, owned-fstat, owned-pio,
owned-stat, owned-path, owned-open, owned-iovec, owned-piov, owned-piov2,
owned-fionread and ioctl-cloexec. Every target depends on the single
`disk-init-runtime` prerequisite. Their 18 output trees are disjoint. The second
make invocation adds a managed-runtime verification before starting them; it
does not bypass cache validation.

## Preserved gates and validation scope

The [static audit receipt](../validation/native-disk-init-matrix-scheduling-20261219/report.json)
records the exact target partition, output roots and reviewed source identities.
YAML parsing, shell syntax, and make dry-runs passed. All 82 targets appear once,
their relative order within each stage is preserved, all 37 common make arguments
are unchanged, and every original recipe command is retained. The sole extra
recipe command is the shared managed-runtime prerequisite in the second stage.
The original dry-run exposes 87 distinct output paths and no duplicates.

Current-image assertions now require 98 objects for callback-dispatch integration;
historical component and predecessor counts retain their original meanings.
The observer transport assertion requires 96 native entries and 96 normal host
returns, matching both the test and the retained remote output. It is independent
of the current image's native object inventory.

Fifteen guest scripts change only their current-image object assertion from 97
to 98. AST comparison and Python compilation checked that those are the sole
semantic edits. The scheduling audit grants no additional native execution,
guest qualification, or full Linux acceptance. The new complete remote matrix
must still pass its unchanged aggregation gates.
