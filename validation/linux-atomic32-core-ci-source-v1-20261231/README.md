# CAS32 provider and atomic32 CI source handoff

This checkpoint contains a new independent GitHub Actions workflow and three source scripts. It does not contain a completed CAS32 qualification or a native atomic32 result.

## Inputs and commands

The workflow checks out HeptaKernel at the event commit and the separate Hepta author at commit 565ee9bb13c06e6aaf748611747617379b76c4c2. Preparation checks all 559 upstream Python inputs against the existing pinned manifest, freezes the component sources and original seed-validator dependencies, and retains the raw Git observations.

The campaign has exactly 15 outer commands: one selected kernel-seed restoration, one complete CAS32 provider qualification, one atomic32 source check, three build/native pairs, and six author/build/native optimization refusals. The standalone native Make target consumes the previously produced build report and library.

The candidate provider reviewed for this integration is tools/qualify_hia_kernel_cas32_v1.py Git blob e1e8695cfa900ef37bf655a999f6bba773018602, 71,211 bytes, SHA256 21df56b399a7dc7ff3d66c3cf49ef1932b3fe460973570545d851746e683bc7d. Its API remains validate_compiler(directory), with provider-relative identities and explicit zero new compiler/native invocations on readback. The final CI checkout freezes the actual provider source used by that run.

## Independent readback

The CI reader calls only the provider's read-only admission and the native driver's data reader. It checks the three retained component builds, original Linux headers, host shims, exact C and worker commands, frozen providers, executable and loaded-text custody, raw return streams, and saved failure pages. The correct campaign must complete 8,146 sequential cases, 26 eight-thread trials and 64 two-thread mixed set/RMW trials. Return totals are derived from the actual records.

The incorrect fetch-add source must fail on the first executed call with one returned call on each side. The incorrect try-cmpxchg source must fail on the second executed call with two returned calls on each side. The before page must exactly equal the full 0xa5-filled page with its 17 input u32 words. The fetch-add after pages must equal that page with only the four-byte counter changed. The drop-expected subject page must equal the complete before page, and its reference page may change only the four-byte expected slot. Their original FAIL reports remain unchanged; expected rejection is recorded separately. Missing terminal records cannot receive known-count or PASS credit.

## Provider source review

The final qualifier's C1-C3 and raw-image chains, compiler inputs, host command producers, exact machine controls, refusal fixtures, observer link, and saved raw-reader results were independently reviewed. The pinned upstream explicit-export writer stores a positive wrapper length in f0's ELF symbol size; its source is Hepta tools/hia_selfhost_exports.py, Git blob 59d0e454e7c562d962b821b5417b03de64dfaa0b. The observer creates raw files with mode 0600, and the provider's final seal changes them to 0400. The portable reader compares these historical and relocated identities separately from semantic results.

This source review does not replace compilation, machine observations, or qualification of the new provider.

## Evidence custody and actual checks

The workflow reuses the unchanged 2,842-byte evidence archiver from hia-production-kernel-entry-v3.yml, SHA256 15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092. It always attempts a complete mode-preserving archive and readback, and uploads available diagnostics if packaging fails. The prior atomic64 workflow is unchanged.

The retained source-check report records three Python AST checks, ten parsed workflow steps, six Bash syntax checks, two embedded Python AST checks, and a pure-data check of the 15-command plan. All passed. A follow-up AST check passed for the whole-page negative-control reader delta; the original source-check report is retained separately. This source task ran zero HIA compilers, zero C compilers, zero provider qualifications, zero native subjects, and zero guests.

No runtime adoption, LKMM proof, full-kernel concurrency proof, or complete Linux acceptance is claimed.
