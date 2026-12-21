# Callback dispatch after the concurrent stack-proof merge

This evidence records fresh ordinary host calls against the frozen local merge
`a29f3f011e5213acd247844639e0d67e6b0896fd`. Its two parents are
`c8742fd38cb58e3dd565e843efca713b8ff69277` and
`bf9574ec21baf4bbf5b88da95a4a5e0b78661792`. The local merge was integrated into
the published commit `97c0558414d57433aefe013f9038fe300d5d0c72`, whose tree is
`b2d4ac61a7cb2f68b17ea63192df0c2b056c6b6d`.

Every recorded native, host, and bridge-word source input was compared with the
published Git blob. The source-equivalence receipt also covers the 547-file
default runtime source closure: 550 distinct paths in the combined set have
identical SHA-256 values. This establishes source equivalence for these inputs;
the host campaign does not qualify a booted guest or the complete runtime.

## Results

| Campaign | Fresh result |
| --- | --- |
| Native component build | COMPILED; two objects; 997-byte caller text |
| Ordinary dispatch campaign | 1,125 calls: 885 ordinary-buffer calls, 232 protected-buffer calls, eight compiled controls |
| Original provider | 261 calls, including 203 admitted calls |
| Controlled provider | 154 calls, kept separate from original-provider credit |
| Production callback suffix | 150 entries: 30 normal, 30 terminal, 90 refusal |
| Full-width normal return cases | 24 cases with a nonzero high half and a zero low half |
| Saved host trace | 885 complete guarded-root observations replayed, zero new native calls |
| Saved bridge observations | 150 observations replayed, zero new native calls |
| Offline tests | Provider reuse 7; complete stack/call-graph proof 23; API compatibility 7 |

The standalone stack requirement was 14,176 bytes against a 65,536-byte fixed
stack. Both native and bridge campaigns record zero guest executions and zero
privileged operations. `runtime_qualified` remains false and full Linux
acceptance remains `HOLD` in this component evidence.

The offline tests exercise both published selector APIs, both positional
`bind_callback` forms, exact agreement when aliases are supplied together,
unknown-value rejection, and rejection before input access. They retain the
upstream complete call-graph checks and deterministic boot-author validation.
The pre-existing 70, 26, and 243 runtime control campaigns are unchanged by this
merge and are outside the 37-test count.

## Retained evidence

`report.json` records the campaign counts, compiler identities, object hashes,
saved readbacks, and archive identity. `source-equivalence.json` records all 550
published blob identities and their byte hashes. `artifact-manifest.json`
indexes all 840 regular files in `artifacts.tar.gz`.

The archive contains the complete four `build/a94-callback-merge-*-r1`
directories: component objects and reports, original provider build, full host
trace and compiled controls, bridge observations, copied component source
inputs, command records, raw logs, saved readbacks, and offline unit logs. The
external locked compiler binaries are identified by their reports and hashes;
they are not copied into the archive. The archive was reopened and all 840
members were checked against the manifest without extracting or executing them.

Run the portable archive integrity check from any location:

```sh
python3 -I -S -B validation/native-disk-init-callback-dispatch-merge-20261221/verify_archive.py
```

The original reports preserve their absolute worktree and tool paths. The
bridge saved verifier additionally authenticates those original paths. Keep
these receipts unchanged; use fresh output directories when reproducing in a
different checkout.

## Reproduction from the published source

At published commit `97c0558414d57433aefe013f9038fe300d5d0c72`, materialize the
unchanged locked Core and disjoint compilers as documented by the repository,
then run:

```sh
make test-native-disk-init-callback-dispatch \
  HEPTA_COMPILER=build/core-compiler/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=build/link-disjoint-compiler \
  DISK_INIT_CALLBACK_DISPATCH_OUTPUT=build/callback-dispatch-native \
  DISK_INIT_CALLBACK_DISPATCH_TEST_OUTPUT=build/callback-dispatch-host
python3 -I -S -B tests/test_disk_init_callback_dispatch_bridge_words.py \
  --native-report build/callback-dispatch-native/report.json \
  --output build/callback-dispatch-bridge-words
python3 -I -S -B tests/test_disk_init_callback_dispatch_bridge_words.py \
  --verify-saved build/callback-dispatch-bridge-words/report.json
python3 -I -S -B tests/test_disk_init_callback_dispatch_reuse.py
python3 -I -S -B tests/test_disk_init_callback_dispatch_stack.py
python3 -I -S -B tests/test_disk_init_callback_dispatch_stack_api.py
```

The host campaign independently replays its saved trace before reporting PASS.
This retained campaign also performed another saved-only readback after both
host campaigns finished and authenticated every recorded current source and
copied source snapshot. No runtime source was changed to create this evidence.
