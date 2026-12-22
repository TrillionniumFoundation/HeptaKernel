# Domain usercopy planner: ordinary native host verification

The four-object graph in [the planner description](native-default-task-domain-usercopy-plan-v1.md)
now has a complete host execution campaign and an independent saved-record replay.
The campaign calls the compiled HIA exports through their declared buffer ABI.
The Python reference computes expected results and complete buffer contents independently.

## Executed coverage

The successful host run returned from all 1,030 attempted native calls:

| Phase | Calls | Purpose |
|---|---:|---|
| Initial domain setup | 14 | Initialize and admit owner, paging, VM state and cached configuration for two domains |
| Initial-state cases | 736 | Exercise admission, binding, request validation and planning against both domains |
| Anonymous-state admission | 24 | Run owner check, VM check and bind for eight model-established anonymous states |
| Anonymous planning | 256 | Exercise anonymous permissions, generation, bank selection, holes and boundary prefixes |

The export totals are 886 planner calls, 116 bind calls, ten owner checks, ten VM
checks, and two calls each to owner initialization, paging initialization, paging
check and VM initialization.

Anonymous cases use both domains, both active table banks, generations 2, 3, 4 and
2^63, adjacent mappings with different physical frame numbers, read-only and
inaccessible pages, holes and the final slot. Each group retains the same actual
host context allocation through its three native admission calls and all 32
planner calls. The anonymous metadata originates in the independent byte model;
allocator and VM commit operations are outside this campaign.

The planner returns zero when it publishes a valid plan. The planned byte count
can be zero or a positive prefix shorter than the request. The model compares
the full 192-byte plan, including the two-segment form and all reserved bytes.
A valid plan describes a later copy operation; ordinary host planning does not
perform that copy.

## What each observation checks

For every call, the runner preserves and compares complete allocation contents
before and after execution, the expected return word, both 32-byte allocation
guards, view addresses, buffer lengths and non-overlap. Refusals must preserve
all buffers. Successful mutations must match the reference byte for byte, with
all other bytes preserved. A begin/return journal records each actual call.

The graph is verified before and after execution. A sealed memory-backed copy
binds the loaded library to the recorded graph, and the runner compares the full
loaded executable text to the expected bytes. Loader controls include an invalid
ELF rejection and a rejection after a successful library load. There are three
load attempts, two successful CDLL returns, and one admitted campaign library;
this count makes no claim about unique dynamic-loader mappings.

All 266 project input files are declared and actually read. The source snapshots,
original object graph identity and complete output inventory are checked again
after execution. Four synthetic comparison controls are recorded separately
from native calls.

Saved mode replays all 1,030 observations and their 2,060 journal rows, checks the
full saved buffers and guards, validates allocation continuity and verifies the
graph again. It performs zero new subject calls and zero new library loads.
Native and saved modes each invoke the original object decoder twice for graph
verification. They run no new HIA compiler or ABI gate.

## Running the checks

Use a writable private temporary directory before starting Python. The original
stack decoder uses the standard temporary-directory API. Each output path must
be new; the runner creates it with exclusive directory creation.

From the repository root, source/model checks are:

```sh
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/test_default_task_domain_usercopy_plan_v1.py \
  --source-only --output /absolute/fresh/source-check
```

Build a fresh ordinary graph with the already-qualified compiler files:

```sh
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/default_task_domain_usercopy_plan_v1_build_support.py \
  --core-compiler /absolute/qualified/core-compiler \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/fresh/objects
```

That build runs nine HIA compiler processes and one ABI gate. Execute its native
host campaign and then verify the saved campaign:

```sh
TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/test_default_task_domain_usercopy_plan_v1.py \
  --graph-report /absolute/fresh/objects/report.json \
  --output /absolute/fresh/native-host

TMPDIR=/absolute/private/tmp python3 -I -S -B \
  tests/test_default_task_domain_usercopy_plan_v1.py \
  --verify-only /absolute/fresh/native-host/report.json \
  --output /absolute/fresh/saved-host
```

Historical saved reports bind their original paths, bytes and modes. Restoring
an archived run requires its exact recorded inputs; substituting a current
checkout changes that identity. A fresh checkout can instead produce a fresh
graph and fresh reports using the commands above.

## Published evidence and integration state

The ordinary object graph is frozen at commit
`bf26e23b4575191c1289af0c8f375eff32f6d357` in
`validation/native-default-task-domain-usercopy-plan-v1-20261222/objects-r2/`.
The independent graph audit in `saved-audit-r4/` passed with 261 graph-source
inputs, 302 frozen build files, eight qualified-tool inputs and all ten export
stack results. Its earlier audit attempts are retained, including the explicit
missing decoder-stream record in R3.

The host capsule records the two failed pre-execution attempts, all source and
comparison controls, the successful native and saved reports, complete raw
streams, and all saved buffers. The first failed attempt exposed the original
tuple/list JSON binding mismatch, corrected in the published R2 build helper.
The second failed before any load or subject call because the default temporary
directory had exhausted its quota; the successful run used a private directory.

These results qualify the ordinary planning and binding functions under their
buffer contract. Physical memory access, default-kernel adoption and guest
usercopy execution remain separate integration work. Full Linux rewrite
acceptance remains open.
