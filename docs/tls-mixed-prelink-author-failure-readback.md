# Original 936 mixed-prelink author failure readback

Status: authored read-only diagnostic; not yet executed. This workflow reads one fixed, already produced GitHub Actions ZIP. Its own success means that original bytes and metadata were read and rebound. The original source workflow remains failed.

## Original observation

- Source: `936573f924410ff471df466577b94606091c9b0a`.
- [Run 49435930921](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921), [job 152172756576](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921/job/152172756576).
- The unchanged original Core bootstrap passed. `author-0` then returned 1 before any ordinary gate source compilation or stack measurement.
- Its stdout is empty. The retained stderr is exactly 2,262 bytes, SHA256 `77293b69b6440c5b263a3655fac4f3e9419d20bc0c10d8a0620cb2620bd766b1`.
- [Artifact 16830852492](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49435930921/artifacts/16830852492): exactly 2,032,526 bytes, SHA256 `b9691263f580c9ab3970d0780ef3653e9dc28c29a3fc1ef9148ac61ecb3c6bb4`.
- The outer job log contains the subprocess receipt but not that stderr's contents. The nested rejection remains unknown until these original bytes are read. No previous candidate's stack bound is attributed to 936.

## Fixed readback

`tools/read_tls_mixed_prelink_author_failure.py` accepts only an output directory beneath the checkout's ignored `build/` tree. Source, run, job, artifact, ZIP size/hash and stderr size/hash are constants, not caller-selectable targets.

The metadata, HTTPS download, CRC/member inventory and selected-member reader are copied byte-for-byte from reviewed diagnostic `7c681bfa1c0b79abe4fe6101095da7cbe89c4f8d`. Only four fixed GitHub API routes are allowed. The read-only Actions token is sent to `api.github.com`; the signed artifact URL uses a fresh request without that token. Redirects remain HTTPS. ZIP bytes must match the fixed size and SHA256 before parsing.

All ZIP members are read with CRC verification and retained in a complete inventory including bytes, hashes, ZIP CRC and mode attributes. Paths, entry counts, compressed inputs, total expanded bytes and individual member sizes remain bounded. Encrypted entries, duplicate paths, symlinks and special files are refused. No member is extracted as an executable or imported.

The diagnostic retains the complete original ZIP, original run/job/artifact responses, exact author command/stdout/stderr, the failed compiled report, original Core bootstrap report, and both uploaded and saved copies of five original project inputs. Those five source byte streams are compared with their fixed original Git blob identities and the diagnostic checkout. The three new diagnostic inputs are retained separately. The exact stderr is printed between `TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_STDERR_BEGIN` and `TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_STDERR_END` as soon as its pinned bytes have passed verification.

Before success, all selected files, ZIP bytes and source files are read again. A complete output inventory records size, SHA256 and file mode. The workflow independently checks that inventory, Git blob contents, the original failure, empty stdout, exact stderr, and all zero-execution fields. It uploads the full original ZIP and every diagnostic output even if later verification fails.

## Execution boundary

There are no author, compiler, disassembler, gate, provider, QEMU or guest commands in this diagnostic. The Python reader installs an audit hook that refuses process creation, shell execution and ctypes library loading. It imports only standard-library data and network readers. The workflow's ordinary Git commands bind its current checkout; they do not execute project or archived programs.

`new_author_invocations`, `new_compiler_invocations`, `new_disassembler_invocations`, `new_native_subject_entries`, `new_provider_entries` and `new_guest_executions` must all remain zero. Original gate compilations are zero; original stack C and required bytes are null. `runtime_qualified` and `mixed_graph_admitted` remain false; full Linux acceptance remains `HOLD`. A diagnostic PASS neither repairs nor reclassifies the original FAIL.

## Isolated CI

The dedicated workflow has only `contents: read` and `actions: read`, a 15-minute limit, and its own ref concurrency group without cancellation. It triggers on changes to its three files under `codex/hia-tls-mixed-author-artifact-*`, or manual dispatch. It does not match the original compilation workflow's branch pattern. No existing workflow, compiler, provider, source limit or stack budget is changed.

Authoring and review do not count as an executed diagnostic. The first actual run, original stderr and artifact inventory must be preserved under their own source identities.
