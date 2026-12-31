# Atomic32 core: frozen local component entry

Status: source and entry preparation only. No component HIA compiler, C oracle,
native subject, guest, or provider qualification was executed by this batch.
The actual preparation checked all 19 source-file identities, parsed seven
Python files with AST, and ran three original Make targets with make -n.
The original native Make target does not implicitly build HIA.

## Frozen inputs

source-freeze.json lists the complete 19-file isolated source tree by relative
path, byte count, SHA256, Git blob SHA1, and file mode. Seventeen existing
component/dependency files come from main commit
80a60cf87953ec993927bb1eada10b6db05ef83d. The repaired CAS32 validator is
d0cb9410fe8c418d785be75a6da780cac13cf211, and the new local runner is
de641e891771282e980f8e6f17cc749b57aadcde. All original HIA, C transport, Linux
header, control, ABI, Make, native-driver and CI-reader bytes are unchanged.

Only the listed files belong in the isolated source directory; a full working
checkout contains unrelated files and is deliberately not accepted as this
frozen tree. The source manifest carries the exact existing Git objects needed
to materialize the tree without relying on a later main branch.

The source entry uses the complete already-qualified CAS32 r2 provider, archived
by the parent at commit 949492e0defac65c36a32c78bb72f9d4ea431cb6. The
three boundary identities were actually read, without executing the compiler:

- compiler: 875055 bytes, SHA256
  cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05, mode 0500.
- qualification.json: 116876 bytes, SHA256
  28c591f7e81a72615fb629f32099f9376557676a047623236411fd3fb0deaad7, mode 0400.
- evidence-index.json: 467389 bytes, SHA256
  95f7dd75eb770fe5f8e3534757b530d252f99702ae4fee602f1421a419ef8214, mode 0400.

The runner checks these identities, copies the entire ordinary-file provider
while preserving modes, and calls the original complete read-only
validate_compiler on the input and its retained copy. It never invokes the
provider qualification CLI or the original seed bootstrap. Existing provider
compiler/observer counts are kept separate from new component counts.

## Intended invocation after root review

The prepared paths observed during this batch were:

- source: /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/source
- manifest: /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/source-freeze.json
- provider: /tmp/heptakernel-a10c-cas32-native-r2/provider

The executor subsequently reported reconnecting and then offline. Their continued
availability must be checked before execution; the Git blobs and original static evidence
do not depend on those local paths remaining present.

Use /usr/bin/python3, whose actual preparation interpreter was Python 3.13.5
and exposed all required fcntl memfd seal constants:

    /usr/bin/python3 -I -S -B \
      /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/source/tools/run_linux_atomic32_core_local_v1.py \
      --source-root /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/source \
      --source-manifest /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/source-freeze.json \
      --provider /tmp/heptakernel-a10c-cas32-native-r2/provider \
      --output /tmp/heptakernel-a10c-atomic32-core-local-campaign-v1/campaign-r1

The output must be fresh and outside both inputs. --plan-only prints the exact
planned component commands and does not admit a provider or execute a command.
It was not used as a substitute for actual native qualification.

## Reused campaign and readback

The runner calls the original CI reader's plans function and excludes exactly
its restore-seed and qualify-provider prefix. It verifies the remaining exact
13-label sequence: original source check; three build/native pairs; and six
-O/-OO source, builder and native early-refusal checks.

The three variants are correct, fetch-add-returns-new, and
try-cmpxchg-drops-expected. A completed accepted matrix would contain six HIA
compiler invocations and three C-oracle compilations. Native helper return
counts must come from the actual retained records; the runner does not predict
the correct-library CAS retry counts.

The original CI verify_variant and native verify_execution are reused without
modification. They read all original page and return evidence, bind loaded
library text and function addresses, and require the exact first-failure
counterexamples for both controls. Their original native reports remain FAIL;
a Make exit of 2 alone does not qualify a negative control.

The component directory includes copied source and provider, each variant's
full build/native outputs, every outer argv/stdout/stderr/exit, retained inner
terminal reports, operation.json, and the final pure readback.json. Input
libraries, C headers, shims, compiler stdin, generated objects, reference
libraries, worker reports, page/call data and controls remain in the original
component builders' and drivers' own custody layouts.

## Unknown counts and bounded workers

For every build/native launch attempt, all affected counters become
value=null, known=false before Popen. The wrapper restores a count only when
the outer command has a terminal state, its last stdout record exactly matches
the inner terminal report, and nested started commands have terminal exits.
The inner report's initial status=FAIL and its initial zero counters are not
treated as proof that nothing ran.

A missing or truncated inner report, missing terminal summary, unknown launch
state, timeout, or incomplete native-worker record retains unknown totals.
Previously verified completed commands remain available as known_subtotal;
observed partial inner fields are retained separately rather than added as
exact totals. A positively observed failure before subprocess start may record
zero. Unknown state cannot yield a campaign PASS.

The wrapper retains command timeouts and tracks only its subprocess and
descendants, checking PID start times before cleanup. This covers the native
driver's separately created worker sessions when observed during the run. It
retains the observed process identities and cleanup outcomes and refuses PASS
if tracked processes or the outer process group remain live. A missing inner
terminal remains unknown regardless of the cleanup result.

After a completed campaign, the read-only mode is:

    /usr/bin/python3 -I -S -B tools/run_linux_atomic32_core_local_v1.py \
      --output ORIGINAL_CAMPAIGN_ROOT --readback-only

It executes no HIA compiler, C compiler, native image or guest. Component
records use absolute paths; restore the recorded layout for exact replay.

## Preparation evidence

review/static-v1/ retains the actual three Make argv, streams, exits, complete
source identities, provider boundary identities and AST results.
validate_source_entry.py is the exact executed preparation driver. No source
or provider execution credit is inferred from these static checks.

publication-manifest.json identifies the new runner, source freeze, this note,
and all preparation evidence. The original component files are identified in
the source freeze and remain unchanged. This entry makes no default-runtime,
whole-Linux, weak-memory-model or live-kernel integration claim.
