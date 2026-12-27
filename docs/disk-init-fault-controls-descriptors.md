# Runtime102 descriptor original-main binding

`tests/test_host_disk_init_fault_controls_descriptors.py` runs the unchanged
`test-native-disk-init-descriptors` observer against the frozen runtime101
boot graph and binds all eight complete boot objects to the independently
verified fault-controls runtime102 image. The baseline report stays in the
original consumer's `--runtime-report` and `--profile-report` roles. The
candidate is verified by its own verifier before execution and during saved
readback. No original validation function is replaced.

The eight-object binding includes the whole descriptor object, not only its
exported entry or a digest of selected instructions. Both linked image forms
must contain the same 102 native objects, including all 101 original objects.
The descriptor object and its original linked host library retain their
original identities. Every imported original source dependency is retained;
the unchanged descriptor recipe is checked separately from unrelated Make
targets. The original frozen-open wrapper and its own source receipts are
also checked.

## Execution and saved readback

The original main contains 5,482 ordinary calls, nine guarded child calls,
and six independently compiled HIA source mutations. A successful new run
therefore records 5,497 actual native calls, 12 HIA compiler processes and six
ordinary linker processes. These counts are required only after the original
process succeeds. A failed process retains its real exit code, stdout,
stderr and incomplete report. This source integration does not by itself
establish that a new run has succeeded.

The readback adapter reconstructs the full ordered 5,482-case input catalog
from the unchanged architectural oracle and checks every input and output
byte in the saved compressed trace. It independently decodes all 256 IDT
gates, the TSS and the GDT, checks all 4,200 initial table-byte refusals and
all 573 controlled GDT bits, and verifies the 113 accepted and 5,369 refused
ordinary calls. There are 35,084,800 output payload bytes to replay.

For each of the six compiled mutations, it checks the exact single source
change, both saved compiler outputs, the whole object, ABI records, linked
text, linker command and the expected output hashes derived from the changed
architectural fields. The original mutation observer retains hashes rather
than complete output roots. The guard child likewise retains aggregate
results rather than guard bytes. Readback preserves these distinctions: it
does not claim to replay saved canary bytes or reexecute those calls.

The saved verifier checks the process command and positive process id, source
root, Python and linker identities, environment, ordered monotonic timestamps,
both exact terminal JSON records and empty stderr, all source snapshots, and
the complete artifact inventory before and after semantic readback. Both
ordinary and mutation allocation ranges must have the complete guard extent
and be strictly typed and disjoint. Output admission refuses overlap with
source trees, toolchains, the prior baseline and retained candidate artifacts.

## Run

Use a new output directory and the actual fault-controls runtime102 report:

```bash
python -I -S -B tests/test_host_disk_init_fault_controls_descriptors.py \
  --runtime-report /absolute/fault-controls/runtime102/report.json \
  --output /absolute/new-descriptor-campaign
python -I -S -B tests/test_host_disk_init_fault_controls_descriptors.py \
  --verify-report /absolute/new-descriptor-campaign/report.json
```

The synthetic evidence controls are run with:

```bash
python -I -S -B tests/test_disk_init_fault_controls_descriptors.py
```

The source controls passed 16 tests with zero skips. They execute no HIA
owner or guest. Native descriptor publication in this campaign remains a
host operation; no LIDT/LTR activation, guest execution, or physical-address
provenance is credited. The default profile and full-runtime qualification
remain unchanged, and full Linux acceptance remains `HOLD`.
