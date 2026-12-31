# Low32 path filter revision 2

This revision retains the first review's two exact atomic64 exclusions and adds
the two Linux reference locks actually read by the low32 dependency chain:

- `compatibility/linux-shmem-reference-lock.json`
- `compatibility/linux-source-lock.json`

Both locks are explicit positive paths for push and pull_request. All original
positive filters remain, including `tests/**`, `tools/**`, `src/**`,
`arch/x86_64/**` and the HIA lock pattern. Dispatch, push branches, concurrency,
runner configuration, acceptance commands and all bytes from `permissions:`
onward are unchanged. The first review remains historical evidence; its manifest
blob is `b6e3e5e3dc201e841fe39e647a6fee0b4677df75`.

The lock inputs are explicit in
`tests/linux_shmem_exec_reference.py:source_paths` and
`tools/build_linux_shmem_reference.py:validate_reference`. The latter hashes
`compatibility/linux-source-lock.json` into the consumed build receipt.

The original workflow is Git blob
`d2ce7003e0d53b12d0260c17679b5a297967a6b8`, 3854 bytes, SHA-256
`2776dc7ea4219c5afe086b98463c7b69119367ef6a135f9c600720ede2a1a357`.
The final workflow is Git blob
`ce51e589acf59ecf57635be3c59ad04276206b09`, 4266 bytes, SHA-256
`0320513e14f9dc23e935040f8fb352b25c39ea8d1db4bf18287ba668f12f8a98`.

The revision-2 pure data check returned exit 0 with empty stderr. It checked 70
source identities, the conservative 60-file static import closure, 21 positive
paths, both exact negative paths, and each added lock as the only changed file.
A mixed relevant change still triggers. The recorded 72fa160 atomic64-only diff
matches exactly two paths before the change and zero afterwards.

The source scope, copied-workspace caveat, and the reason to preserve
`verify.yml` are retained in the first review and the full revision-2 report.
No blanket docs or validation ignore is added. There were zero Make, compiler,
native-subject or guest executions and no workflow run or ref mutations.

This is a dependency-safe trigger change, not evidence that queued jobs ran or
that all CI resource pressure is resolved. GitHub path order follows its
[documented semantics](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpathspaths-ignore).
