# Independent runtime103 stack mutation controls

This runner locates the frozen r2 builder through the candidate report, pins
its complete source digest and executes its independent runtime103 verifier.
It can live in a separate directory and does not change the frozen candidate.

| Cohort | Rejections | Integration boundary |
| --- | ---: | --- |
| Boot | 48 | Original `run_controls` entry point, unchanged |
| Fault / IST1 | 40 | New admission wrapper; original complete mutation body and fault proof |
| Syscall / terminal exit | 57 | Explicit runtime103/native-dispatch wrapper; original complete mutation body and proof |
| Callback return | 19 | Candidate dispatch selection and proof field; original mutation catalog and proof functions |

All five assembled boot positive controls are retained. The assembler and
decoder execute where the original cohort requires them. No altered image,
native subject or guest executes.

The original fault, syscall and callback command wrappers admit historical
runtime reports. The syscall wrapper explicitly selects 100 or 101 objects.
Those entry points remain intact. The new adapter derives separate wrappers
after independent runtime103 admission and never monkeypatches the original
verifier or describes the candidate as a 101-object image.

Each original control file has an exact SHA-256 pin. The complete derived
function and every substitution are saved, including offsets and both old and
new text. Reversing those edits must recover the entire original function byte
for byte. Mutation catalogs, expected refusal conditions, stack capacities,
margin policies and proof implementations remain unchanged. Reports identify
the unchanged boot entry separately from the three new wrapper entry points.

## Run and retain the evidence

For a separate directory, preserve the two new Python files under `tests/` and
this document under `docs/`. Original controls load from the baseline checkout
already recorded in the frozen candidate report.

```sh
python3 -I -S -B tests/test_disk_init_device_prepare_string_v1_stack_controls.py \
  --original-root /absolute/original101/HeptaKernel
python3 -I -S -B tests/disk_init_device_prepare_string_v1_stack_controls.py \
  --runtime-report /absolute/runtime103/report.json \
  --output /absolute/fresh/runtime103-stack-controls
python3 -I -S -B tests/disk_init_device_prepare_string_v1_stack_controls.py \
  --verify-report /absolute/fresh/runtime103-stack-controls/report.json
```

The complete cohort requires 164 rejections plus five assembled positive
controls. Repeated `--cohort boot`, `--cohort fault`, `--cohort syscall` or
`--cohort callback` selects an explicit development subset. It cannot claim
the complete cohort.

Readback re-verifies the positive runtime103 candidate, rehashes every retained
artifact, and checks wrapper inverses and counts. It does not rerun the negative
mutation oracles; the report states that limit. Original producer reports,
modified image copies, objects, sources and diagnostics remain available.

This suite supplies no new guest credit and does not replace the separate
34-case guest campaign. Passing these controls does not establish SMP, nested
fault recovery, scheduling or full Linux compatibility. Full Linux acceptance
remains `HOLD`.
