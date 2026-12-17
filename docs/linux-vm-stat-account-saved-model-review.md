# Independent review of the saved VM accounting observations

The complete original accounting campaign has passed a separate data review.
The reviewer read all 2,866 recorded source returns and eight caller-contract
refusals without loading the campaign driver, the source-model module, or any
HIA or native component. The original campaign and its reports remain unchanged.

## Exact inputs and result

The original report is Git blob `669d483d9fe1927d93801900c54e0e53c9808a7d`,
39,931 bytes, SHA256
`e6f36f96043d1d5560cafe07dd8f13a05d70a9fe6cafa4ac5d2c5b87dc8c6d66`.
It binds the unchanged `17640` ordinary-buffer model, both HIA source files,
their independent source review, and the frozen `e314` campaign driver.
The complete original archive and both gzip streams are described in the
[campaign record](linux-vm-stat-account-source-model.md).

The independent result is Git blob
`e0f21d798a1ee6c74a74fc7eaf8df736e12121a2`, 29,518 bytes, SHA256
`3dfe54ad1bc14bc04186565ddd9e44fceb97c0813ba6868c794cb0b606e1418c`.
Its [original JSON](../validation/linux-vm-stat-account-model-8180/saved-review/review.json)
identifies all 79 completely read and reread input paths and the exact reviewer.

## What the independent calculation checked

The reviewer uses Python integer arithmetic directly from the pinned Linux
relation. It decodes the delta as signed 64-bit, updates the unsigned total
modulo `2^64`, and applies the exec-before-stack-before-data priority using
individual flag bits. The disabled profile ignores shadow-stack bit 37; the
enabled profile includes it in the stack predicate. Both preserve exec priority.

Every named fixture's observation bytes and documented dimensions are rebuilt:
all 32 relevant flag projections, all 64 bit positions in the six words, all
flag-bit perturbations, all malformed shape pairs, zero-delta output patterns,
disjoint shared backing layouts, and all six eight-step snapshot sequences.
The six sequences check the previous actual after-image against the following
observation. They use fresh allocations; no persistent MM identity is implied.

For all normal cases, the full before and after allocation hashes are
recomputed. The independently calculated output is substituted into a copy of
the before-image, and that complete expected allocation is compared with the
saved after-image. This checks every readonly byte and every guard byte as well
as the mutable output.

| Observation checked | Amount |
|---|---:|
| Complete source returns | 2,866 |
| Success returns | 2,560 |
| Shape refusals | 306 |
| Complete ordinary allocation bytes | 513,357 |
| Readonly payload bytes | 134,180 |
| Output payload bytes | 88,772 |
| Guard bytes | 290,405 |
| Pre-entry overlapping-view refusals | 8 |
| Separate unchanged alias-refusal allocation bytes | 1,152 |

The original model's event representation is an ASCII record of access kind,
root label, absolute bytearray offset, and byte value. The reviewer reconstructs
all 48 input reads followed by all 32 output writes for each successful case
and compares the SHA256 with the original observation. It checks all 122,880
read events and 81,920 write events. Shape and alias refusals require the empty
event digest and zero content accesses. These are comparisons of saved model
observations; no new machine trace is created.

Function, block and branch entry counts are reconstructed from the selected
finite control path and the fixed byte-loop lengths. The original aggregate
counts must agree with every case and with the complete stream. Recorded step
counts sum to 3,650,281, with a maximum of 1,435 and depth two. The review sums
and compares those step observations; it does not reinterpret HIA to derive
an independent instruction count.

## Review corrections and retained history

Three data-review invocations are preserved. The first expected the generic
status `PASS` while the fixed original report uses `SOURCE_MODEL_CHECKS_PASS`.
It stopped before case review. The second completed the 2,866 ordinary cases
but expected alias start offset 48 instead of the original fixture's 40.
Both failures concern the new review's expectations. Their exact script bytes,
stdout and stderr are retained under `saved-review/history`.

The final reviewer requires the exact original status and the exact original
alias starts 16, 32, 40 and 64, with 32-byte outputs overlapping the input span
32 through 80. It also requires the complete refused allocation to have
144 bytes. The original model, driver, HIA sources and results were not changed.
The third data-only invocation returned zero and retained the complete PASS
review. No model case was repeated while resolving these review errors.

## Remaining limits

The original model instrumentation, Python and saved-observation custody remain
trust premises. Initial guard-pattern generation is not rerun; all saved guard
bytes are compared before and after. The evidence does not establish native
execution, authentic current-MM counters, coherent concurrent capture, live
READ_ONCE/WRITE_ONCE behavior, configured shadow-stack authority, lifetime,
physical publication, or whole-Linux acceptance. These remain separate
integration requirements.
