# Native six-frame reserve evidence — 2026-12-31

Status: **NATIVE_PRIVATE_BUFFER_PASS**.

The unchanged two-object owner/PMM library executed 49 top-level native calls
over private, disjoint guarded host mappings. All calls returned and passed
complete return/post-state checks. Eighteen invalid-length calls returned
-EINVAL with all three payload mappings set to PROT_NONE.

- Actual native job: ai395 / 1a2cbed8770-13a23-419f, exit 0.
- New native report: native-r1/report.json, 393913 bytes, SHA256
  76cfb4ade023c39e6d4a99b2f8b0c92a85338b8592e8fe4bfac84fd2955d6980.
- Native driver: 30962 bytes, SHA256
  425493de222a2ab46078cda31d979750b591f63f57a4785f77b6e59e313ca995.
- New compiler launches: 0. New decoder launches: 0. Guest executions: 0.
- The 16 interpreter-injected provider controls and 3 altered-HIA controls are
  retained but excluded from native credit.
- No live PMM, physical-frame access, terminal publication or exec commit is
  claimed.

See ../../docs/exec-frame-reserve-native-v1.md for the exact ABI, model,
selection, immutable native-image binding, run identity and reproduction steps.

evidence.tar.xz retains all newly created source and execution files and both
complete original packed capsules. index.json describes every archive member,
including its size, mode, owner metadata and SHA256, and pins the compressed
archive. The duplicate restored input trees are intentionally represented by
their original complete capsules, rather than stored twice.

Inside the evidence:

- capsules/static contains all 18 original archive parts, compressed index,
  archive summary and unchanged static restorer.
- capsules/source contains the complete original source archive, manifest and
  unchanged source restorer.
- capsule-restoration-r1 contains full actual restore argv, stdout, stderr and
  results.
- consumer-preflight-r1 contains metadata/model consistency and -O/-OO rejection
  evidence. These operations execute zero generated subject calls.
- native-launch-r1 retains the bounded actual native subprocess command,
  complete stdout/stderr and terminal status.
- native-r1 retains the frozen consumer, pure-reader binding, fixed selection,
  actual full post-state bytes for all 49 calls, per-case pending/returned
  observations, final loaded-text readback and complete report.
- outer-executions retains the durable remote execution status and stream
  records used to establish the runs.
