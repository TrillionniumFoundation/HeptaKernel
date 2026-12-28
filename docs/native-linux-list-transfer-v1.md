# Native HIA list transfers

The checked HIA queue family now implements Linux `list_cut_before` and
`list_bulk_move_tail`. Both operate directly as compiled HIA machine code over
the existing stable, exclusively owned arena of 16-byte nodes. They validate
complete ring membership and reciprocal links before changing any bytes.

## Behavior

| Operation | Result |
| --- | --- |
| `native_linux_list_cut_before_v1` | Transfer the prefix strictly before an entry into a distinct empty head. Using the source head as the entry transfers all members. Using the first member is a read-only success. |
| `native_linux_list_bulk_move_tail_v1` | Move an inclusive ordered member interval to its own ring's tail. Singleton intervals are valid. An interval already ending at the tail is a read-only success after full validation. |

Malformed scalar geometry is rejected before loads. Foreign members, reversed
bulk intervals, damaged distant links and invalid destination ownership return
unsigned `-EINVAL`; refusals preserve the complete allocation. Unrelated slots
may contain arbitrary data and remain unchanged. The contracts are described
in the [cut-before](native-linux-list-cut-before-v1.md) and
[bulk-move](native-linux-list-bulk-move-v1.md) component documents.

## Selected native qualification

| Campaign | Ordinary native calls | Protected-memory calls | Compiled incorrect implementations detected |
| --- | ---: | ---: | ---: |
| Cut-before primary | 2,579 | 40 | 6 |
| Bulk-move primary | 4,469 | 47 | 6 |
| Additional joint contracts | 11,531 | 0 | 0 |
| Selected total | 18,579 | 87 | 12 |

The joint runner imports neither component's author nor its case model. It
checks independently relabeled offsets, sequence transformations, complete
allocation bytes and actual forward/backward ring traversal. Its 11,531 calls
include 3,991 cut-before and 7,540 bulk-move calls, 23,636 ring decodes and 5,201
retained-buffer continuity checks. Mixed histories exercise both providers on
the same retained allocation. Repeated tail moves and full-cut inversion check
stateful identities in addition to individual examples.

All 18,579 selected saved observations replay in fresh processes with zero new
subject calls, compilations or library loads. Seven altered-evidence controls
reject missing bindings, changed counters, false runtime credit, a missing
record and a changed canary byte. Each primary object also passes the five
generic saved-stack controls. Earlier development runs and incorrect-subject
execution counts are excluded from the selected ordinary-call total.

The native text sections are 7,676 and 7,862 bytes. Under the unchanged
`3 * (body + 8) + 4096` policy, required stacks are 18,688 and 19,120 bytes,
respectively, within 65,536 bytes. Both source objects compile twice identically
with the pinned native compiler. Native prelink, exact exports and ABI metadata,
complete linked/loaded text and the full call graph remain checked.

The [raw evidence and receipt](../validation/native-linux-list-transfer-v1-20261228/README.md)
include the complete selected execution directories and an archive member index
whose bytes, modes and digests were all checked after packing.

## Reproduce

Restore the original qualified tool capsule in a fresh directory:

```sh
python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /absolute/list-transfer-tools
```

Build and run each operation through Make, selecting fresh output directories:

```sh
make PYTHON=python3 test-linux-list-cut-before-v1-native \
  LINUX_LIST_CUT_BEFORE_V1_CORE_COMPILER=/absolute/list-transfer-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  LINUX_LIST_CUT_BEFORE_V1_DISJOINT_DIR=/absolute/list-transfer-tools/qualified-tools/disjoint \
  LINUX_LIST_CUT_BEFORE_V1_OUTPUT=/absolute/cut-before-native

make PYTHON=python3 test-linux-list-bulk-move-v1-native \
  LINUX_LIST_BULK_MOVE_V1_CORE_COMPILER=/absolute/list-transfer-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  LINUX_LIST_BULK_MOVE_V1_DISJOINT_DIR=/absolute/list-transfer-tools/qualified-tools/disjoint \
  LINUX_LIST_BULK_MOVE_V1_OUTPUT=/absolute/bulk-move-native

python3 -I -S -B tests/test_linux_list_transfer_contracts_v1.py \
  --cut-build-report /absolute/cut-before-native/build/report.json \
  --bulk-build-report /absolute/bulk-move-native/build/report.json \
  --output /absolute/list-transfer-contracts

python3 -I -S -B tests/test_linux_list_transfer_contracts_v1.py \
  --verify-only /absolute/list-transfer-contracts/report.json
```

The existing native primitive CI workflow has two additional matrix jobs.
Each checks generated source, executes the native campaign, replays it, runs
its independent contracts and validates saved stack records. Its nine matrix
entries and ten shell blocks passed local structural and shell syntax checks;
hosted execution retains its own Actions result.

## Remaining integration

These are ordinary native components. Default runtime consumers, concurrent
publication and the Linux C raw-pointer ABI require their own implementations
and qualification. The ready scheduler retains its atomic bitmap; sequential
byte-store list operations require an explicit ownership design before use
there. This delivery contains no guest boots and changes no whole-Linux
acceptance state. Full acceptance remains **HOLD**.
