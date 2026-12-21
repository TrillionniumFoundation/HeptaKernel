# Native compact borrowed-view compiler

This isolated profile reduces private caller frames above an unchanged ordinary
provider. It does not change the provider object, the 65,536-byte boot stack, or
the existing three-times-bound plus 4,096-byte reserve policy. A source checkpoint
is not a release: the lock must come from actual native qualification and then
reproduce in released mode. Consumer source is excluded from the compiler closure.

## Profiles and admission

| Item | Contract |
| --- | --- |
| Payload | `hepta.hia.program.compact.v1 selfhost_elf` |
| Compiler | `hepta.hia.compact-compiler.v1 selfhost_exec` |
| Ordinary metadata | `.hia.abi`, `HIALVW01`, contract 1 |
| Function/block parameters | At most four typed values |
| Instruction/call/edge arguments | At most four typed values |
| Private results | Zero or one scalar, including bool; no view, owner or tuple |
| Public ABI | Existing scalar/readbuf/mutbuf rules; at most six register words |
| Payload capacity | 128 functions, 1,536 blocks, 8,192 instructions |
| Compiler capacity | 192 functions, 2,048 blocks, 10,000 instructions |
| Private workspace | Existing 2 MiB layout |

A view occupies one typed value and a complete sixteen-byte staging slot. Its
public representation consumes two register words. A private four-view call is
therefore admitted, while exporting its eight-register-word signature is refused.
Two views plus two scalars fit the existing public ABI.

Literal sibling-range disjointness, parent-loan exclusion, checked subview bounds,
and ordinary effects remain mandatory. There are no raw privileged operations or
privileged import effects. The unchanged native 24-object gate validates actual
ordinary graphs. Ordinary metadata alone does not certify compact provenance:
consumers bind the exact source header, released compiler and original object.

## Frame layout

For maximum function-local SSA index M, the compact private frame is
`16 * (M + 2) + 80`. The old scratch region occupies 576 bytes. The new region
contains four sixteen-byte input slots at offsets 0–63 and one sixteen-byte
result slot at offsets 64–79. Calls and block edges share the input slots.
A scalar result uses the first eight bytes of its slot. The scratch region ends
exactly at the lowest local-variable slot. Existing local-variable offsets and
the saved incoming result pointer stay unchanged.

The private caller's RSI result address and both result-reading emitter paths
move from offset 512 to 64 together. Merely reducing the allocation would leave
old result accesses beyond the frame. Wider parameters, argument lists and
multiple/resource results are refused before machine-code emission.

A public wrapper with P typed arguments uses `16 * (P + 1)` bytes and RBP minus
16 for its result. Argument slots end where the result slot starts. The old
wrapper uses `16 * (P + 4)` and RBP minus 64. Every allocation remains a multiple
of sixteen; CALL return addresses and saved frame pointers remain charges in
the runtime analyzer.

For paired qualification sources this requires 496 fewer bytes per private
frame and 48 fewer bytes per public wrapper. These per-frame differences do not
establish a whole-runtime bound. The runtime must decode its linked call graph,
retain the provider's complete original text and recompute its fixed-stack policy.

Only the compact payload sets private mode word 744 to one. Every semantic pass
first resets it to zero. The new compiler's own header and every predecessor
header use the original layout and limits. Existing direct self-tail jumps are
retained and tested. General tail forwarding to an external provider is not
introduced or claimed.

## Native qualification

Four native executables must be identical: one seed emitted by the released
disjoint compiler and three successors. Python authors HIA source and drives
observations; it supplies neither machine code nor a new executable seed.

The campaign contains a three-root cross-object coordinator with a four-argument
private helper, a scalar bool helper, a zero-result helper, four-value CFG edges
and the unchanged ordinary copy provider. Another fixture passes all eight words
of four private views. Twelve public signatures cover zero arguments, integer
widths, bool, scalar/view permutations and the six-register boundary. A scalar
self-tail fixture retains the original bounded-frame behavior.

On a passing run, the campaign records 204 normally returning subject calls,
including 144 original copy-provider admitted calls. That provider count is
derived from the graph, rather than an instrumented import counter. Every root
and exterior guard is checked, saved and independently replayed. Original
objects, linked text, loaded text, complete metadata and declared rel32 patches
are rebound and reread.

`tools/compact_frames.py` independently counts source variable declarations,
decodes complete emitted text, binds every private prologue and public wrapper,
and checks actual private-call argument/result addresses and result loads.
It compares complete call inventories and each frame with an independently
emitted predecessor object. This is frame evidence, not a whole-image stack proof.

Seven compiler defects are each compiled twice by the released producer:

- Two admit a forbidden fifth value or a private scalar tuple. Their emitted
  subject objects are saved and never executed.
- Four emit the old private/export frame or a wrong private/export result offset.
  The exact emitted-layout observer must reject them. Arithmetic divergence is
  not required or claimed.
- One omits mode reset. A real native compiler entry receives new, old and refused
  payloads in the same initially dirty 2 MiB workspace and must disagree after
  a new-to-old transition.

The baseline and reset control each make twelve guarded in-process compiler-entry
calls, with read-only input and guard pages at both allocation ends. These 24
calls are separate from subject calls and retained native compiler process
invocations. Fresh CLI processes alone cannot qualify the reset requirement.

Six metadata/relocation corruptions must be refused by the unchanged native gate
with unchanged refusal output. Source refusals cover new arity/results, inherited
loan failures, unsupported headers, privilege/allocation and public register
overflow. Every predecessor header retains byte-identical fixtures. Rebuilding
the complete old disjoint compiler must reproduce its exact executable.
Twenty-two capacity cases cover old and new payload/compiler boundaries.
All sixteen root toolchain locks and the released anonymous-init lock stay intact.

## Release interface

```sh
python3 -I -S -B tools/bootstrap_hia_compact.py \
  --root .upstream/hepta-core \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --core-compiler build/core-compiler/native-compiler \
  --output build/compact-compiler \
  --candidate
```

Candidate mode writes only the output's `candidate-lock.json`. The workflow logs
its exact bytes between `COMPACT_CANDIDATE_LOCK` markers and retains all producer
and qualification artifacts. The released lock belongs at
`compatibility/hia-compact/toolchain-lock.json`; no hash is invented from review.
Released mode omits `--candidate` and reproduces the complete frozen lock.

`validate_compiler(directory)` rereads the static source closure, all generations,
qualification objects/reports and recorded tools. Stable lock evidence excludes
allocation addresses and observation-file hashes. Complete original observations
remain in retained artifacts.

This campaign executes ordinary host subjects and compilers. It grants no
privileged, guest, original ext2 runtime or Linux-wide acceptance. Each consumer
still requires its released-compiler build, source/object custody, host contract
campaign, final-image stack proof and actual guest results.

## Reproducing the frozen release after shared tooling changes

The released compact lock binds all 53 qualification source files, including the
shared boot-stack checker imported by the frame observer. A later change to that
checker invalidates the current tree's source digest even when the compact
compiler executable and the observer's two imported decoder functions are
unchanged. Reproducing the old release requires its exact source closure.

The workflow checks out commit `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`
separately. `tools/materialize_released_source.py` reads the
[recorded 53-file map](../validation/hia-compact-released-20261214/source-inputs.json),
checks its canonical digest against the explicit pin and the frozen lock, and
materializes those Git blobs plus the exact lock into a new directory. The
workflow then runs the unchanged bootstrap from that directory with absolute
paths to the qualified producer artifacts. It reruns the full native campaign,
requires exact released-lock equality and the original strict validator, and
rechecks the materialization after execution. The complete source and identity
receipt are retained with the new build artifacts.

This path preserves the current runtime's shared stack checker and the old
compact lock. The TLS-call and timer-call locks continue to bind the same compact
lock bytes. An explicit candidate without a released lock still runs from its
current source tree; a successor released lock requires a new explicit source
binding. No frozen source digest or consumer verifier is relaxed.

Each successful execution is a fresh reproduction of the original compact
release. Its native observations are recorded separately from the December 14
run below. They do not qualify newer shared runtime tooling, a current kernel
graph or guest execution. To validate a reproduced compiler, invoke the original
`validate_compiler` from its materialized source root with the source and artifact
files still present.

## Fresh frozen-release reproduction on 2026-12-21

An operator-host execution of the updated workflow's release build step passed
with qualified cached Core, kernel and disjoint producers. It materialized the
exact 53-file closure and separate lock, rebuilt all four primary compact
compiler generations, executed 204 new native subject calls and 24 new native
compiler-entry calls, passed the unchanged strict validator, and reverified the
materialized source. All four executables were 867,375 bytes with the released
`cb51f78a...` SHA-256. The source-map, qualification and lock digests reproduced
the exact values recorded below. The current shared stack checker stayed at its
newer identity throughout.

[This run's complete report and source receipt](../validation/hia-compact-release-reproduction-20261221/README.md)
record the actual commands and artifact identities. The counts describe this
fresh compact execution only; producer bootstrap stages reused qualified cache
artifacts, and the historical December 14 counts are not added. Guest and
privileged execution counts remain zero. This operator-host receipt covers the
release build step; GitHub workflow execution has its own CI record.

## Observed candidate and released qualification on 2026-12-14

The [candidate run 49234937402](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49234937402) passed on source `653f795dbb7bd92d63b6f3c0d4271bd4956b2d17` with released:false. After its measured lock was frozen, [run 49274113424](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49274113424) / [job 151599662844](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49274113424/job/151599662844) passed on `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07` with **released:true**. Every job step succeeded; the strict validator reproduced the full frozen lock.

All four compact executables were 867,375 bytes with SHA-256 `cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`. The exact 218,668-byte lock has SHA-256 `7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac`. The candidate transcript, released transcript, frozen file and downloaded released artifact member are byte-identical. All 53 source inputs agree individually; source-map SHA-256 is `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`, and qualification SHA-256 is `f6e2fc566ff79463515213dffc9996ea8d2d83572ed808ec7514d285a80bd5b2`.

The released run observed 204 ordinary subject calls, 144 original-provider admitted calls, 24 native compiler-entry calls, 15 paired frame observations, 61 source refusals, 22 capacity cases with 11 refusals, six static metadata refusals and all seven compiler controls. The provider count is admission-derived, not an instrumented import count. Old fixture objects, all 17 previous toolchain locks, original producer output and fixed instruction ceilings were preserved. The successor's actual 9,991 instructions fit the unchanged 10,000-instruction ceiling.

[The complete released evidence](../validation/hia-compact-released-20261214/README.md) retains raw logs, API metadata, exact artifact report, lock identity, all 53 source comparisons and per-file digests. These counts belong to one released run; repeated candidate coverage is not added. This compiler result adds no privileged or guest execution and does not qualify a consumer's whole-image stack or Linux runtime.
