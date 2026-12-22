# Ordinary directory fstat and enumeration: independent reference R1

This source/model-only cohort composes the published metadata model and original DIRENUM1 model over four retained allocations: immutable image, 1,336,192-byte owner, 122,880-byte enumeration system, and a separate 4,096-byte stat output. No HIA is interpreted, compiled, linked or executed.

Eleven deterministic scenarios completed 401 Python model transitions: 221 fstat observations, 53 probes, 28 replays and 99 init/open/dup/close operations. Shared cursors completed all 261 filesystem records in these scenarios, including the 249 records in the six original complete e2fsprogs directory fixtures. The fixtures retain all three original 8 MiB images inside their compressed source archive; this run read them in memory and did not mount them or issue Linux directory syscalls.

The model retains one four-buffer set throughout each lifetime. It tests shared aliases, independent opens, full and first-record-prefix replay, zero-byte copy-fault replay, zero-count advancement past a complete dead block and leading tombstone, all-deleted EOF, repeated EOF without generation change, nonlast/last closes, full sidecar clearing, and generation-increasing OFD reuse. Complete owner/system/stat buffers are compared by the model at each step. fstat preserves the whole owner and system and only replaces the first 144 output bytes; enumeration preserves the separate stat output.

Only DONE/FRESH permits fstat or lifecycle calls. While READY the scenario changes only completed_bytes/copy_fault and immediately replays. Three additional model API checks reject a fstat/lifecycle insertion during READY and a completion that is not a whole-record boundary. These checks are not native calls. Copy completion itself remains explicitly scripted protocol input; no usercopy or user pointer behavior is claimed.

The two new source interfaces are:
- reference.expected(exported, image, owner, system, stat_output, *, linear_return, linear_payload) -> (return_code, complete_four_buffers).
- cases.scenario_specs(fixtures) and cases.trace(spec), yielding call rows with before/input/patches/expected_after followed by one summary.

A future native harness must compare retained actual allocation bytes to before, apply only the listed small patches, compare input, then invoke the correct three-view export and feed its actual output onward. It must never reset an owner to a model-predicted state.

All 25 project files actually read and 21 project modules, the full original compressed image/fixture archives, the original driver, 401-row model journal, actual job metadata/stdout/stderr, both new sources, and this packager are retained. Sources were reread with exact bytes and permissions. The official Linux metadata basis remains the already published fstat reference cohort; no new Linux kernel execution or source-reading credit is taken here.

Actual new HIA compiler/gate/native/privileged/guest counts are all zero. The separate six-object graph R1 stack failure is not changed or qualified by this model result. No production source, prior frozen graph, default image or paused privileged branch was modified.
