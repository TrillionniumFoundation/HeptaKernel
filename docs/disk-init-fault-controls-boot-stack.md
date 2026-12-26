# Runtime102 original boot-stack controls

The original `tests/test_disk_init_boot_stack.py` consumer reads the supplied
ELF pair and physical symbols directly. Its generic stack checker supports
the full runtime102 object inventory. This adapter verifies the complete
candidate first, then runs that unchanged original main exactly once in a
fresh process with the actual runtime102 report.

The direct main invocation is recorded explicitly. The original Make recipe
and frozen-open profile wrapper are not run, and the original runtime101
verifier is never given the runtime102 report. The baseline verifier remains
part of the candidate's original-baseline preflight.

## Complete original catalog

The original main assembles 42 static fixtures: five positive controls with
independent stack bounds of 8,312, 48, 288, 128 and 112 bytes, followed by
37 rejection controls. Eight altered ELF pairs and one ELF32 entry control
check the actual candidate's bootstrap, frame extent, stack margin, handoff,
ELF conversion, native hash binding and caller reachability. Two additional
symbol-boundary controls reject an ambiguous or oversized boot region.
The complete catalog therefore contains five positives and 48 refusals.

All fixture objects and altered images remain unexecuted. The 42 assembler
invocations are reported separately; they are neither HIA compilation nor
native kernel execution. Guest, native subject and privileged-host counts
remain zero.

## Saved semantic verification

The reader derives the exact 42 fixture sources from a restricted reading of
the original test's literal declarations. It does not execute the original
test body to do so. It checks each original assembler argv, complete source
and object, decodes the retained object and repeats its original stack proof.
All original result records and the positive/refusal ordering must agree.

Each of the nine retained ELF pairs is rederived byte-for-byte from the
unchanged candidate. The reader rebuilds only the copied executable metadata
in memory, including the original controls' explicitly refreshed native-text
hashes, and reruns the original semantic rejection. It also repeats both
boundary controls and the complete positive 102-object proof. The explicit
65,536-byte candidate stack evaluation differs from the build's default
evaluation only in its `candidate_only` provenance flag.

The outer driver binds every source to a distinct named frozen snapshot,
validates the original process state and terminal output, and reads the exact
complete artifact inventory. Saved verification adds no assemblies, HIA
compilation, native calls or guest boots. Read-only decoder subprocesses may
use private temporary files; they do not modify the retained campaign.

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_boot_stack.py \
  --runtime-report /absolute/runtime102/report.json \
  --output /absolute/new/boot-stack
python3 -I -S -B tests/test_host_disk_init_fault_controls_boot_stack.py \
  --verify-report /absolute/new/boot-stack/report.json
python3 -I -S -B tests/test_disk_init_fault_controls_boot_stack.py
```

Nine local reader controls pass without skips, including independent assembly
of three static fixtures. Their retained-object replay allows decoder calls
only and confirms the complete artifact inventory is unchanged.

The actual candidate campaign must pass before this target receives execution
credit. This adapter alone is not that result. It qualifies the synchronous
one-BSP boot path; interrupt, syscall, fault, nested-entry and terminal-stack
obligations remain separate. Whole Linux acceptance stays `HOLD`, and the
production default is unchanged.
