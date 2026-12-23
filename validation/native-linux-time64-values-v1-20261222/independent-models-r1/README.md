# Independent Linux time64 values: source and Python model evidence

This packet preserves the independent reference, boundary cases, and model tests for five supplied-value time64 operations. It contains one original Python model campaign and a subsequent pure I/O archive/readback. It does not establish HIA compilation, native execution, a clock source, a syscall, usercopy, a guest boot, or full Linux compatibility.

## Retained history

R1 is an unexecuted three-file model draft. Independent complete-source review found no numerical semantic defect against the four pinned Linux originals. It identified a test-strength gap: rejection cases called the same reference to determine their return values without independently requiring EINVAL. A malformed output shape wrongly accepted as a no-write success could evade those checks.

R2 preserves the reference and corpus bytes exactly. Its test file adds only a 1,196-byte independent rejection-category test. Removing that one block restores the complete R1 test file. The new test independently classifies 193 EINVAL vectors and independently checks normal false results from validation. It does not add vectors.

Original model job 1a2a17cf557-d253-10731 ran ten Python model tests successfully and retained all 2,218 vectors, including every input and expected root byte. The original audit records three declared and three actually read project sources, two loaded project modules, unchanged source bytes and modes, and no forbidden subprocess/ctypes/socket event. Its complete stdout, stderr, request, start, terminal records and durable job files are retained. The two preparation jobs are retained separately.

| Export | Vectors | EINVAL returns | Normal validation false |
| --- | ---: | ---: | ---: |
| native_linux_ns_to_timespec64_v1 | 301 | 8 | 0 |
| native_linux_timespec64_to_ns_v1 | 160 | 96 | 0 |
| native_linux_timespec64_validate_v1 | 447 | 15 | 356 |
| native_linux_timespec64_compare_v1 | 818 | 34 | 0 |
| native_linux_timespec64_add_safe_v1 | 492 | 40 | 0 |

These are finite oracle vectors, not a count of native calls or an exhaustive enumeration of u64 inputs. All case IDs are unique; random stimuli are not claimed to be independently deduplicated.

## Source and semantic boundary

The source manifest binds the final three files and their POSIX modes. Full Linux originals from commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d are preserved with their original headers and identities:
- include/linux/time64.h
- include/vdso/time64.h
- include/uapi/linux/time_types.h
- kernel/time/time.c

The oracle uses Python integers, signed interpretation of complete u64 words, and divmod. It does not import HIA, its author, a compiler, or native code. The checked facts include minimum signed nanoseconds, the Linux coarse seconds saturation thresholds, exact same-second nanosecond differences, and preserving a nonzero nanosecond field when adding within TIME64_MAX seconds. The supplied-value API explicitly rejects malformed view lengths or normalized-value precondition violations before writing output.

The model does not prove physical disjointness. Separate input/output roots and resident, stable bytes remain calling preconditions. No actual Linux helper or Linux syscall was executed in this campaign.

## Capsule contents and replay boundary

The archive has a complete internal member manifest, original absolute-path mapping, the R1 draft, R2 source/preparation/model outputs, all 2,218 JSONL vectors, four complete Linux source files, original tool response records, the four original source/model durable job directories and the pure I/O receipt-writer job, peer review observations, and the exact single-block test diff.

The packaging program does not import the project or rerun a model. It checks retained JSONL structure, counts, IDs, unchanged input roots and error outputs; it then reads every archive member and rereads every original file, comparing complete bytes, modes, size and hashes. The packaging command's own original request/status/streams are an external companion because a job cannot put its future terminal record into its own archive.

To inspect the original execution, use the retained original command and stdin, not a reconstructed PASS report. R1 remains PREPARED_NOT_EXECUTED. The archive readback is preservation evidence, not another model campaign, and does not authenticate an adversarial report author.
