# Native exec joint frame owner and PMM qualification

## Result and production boundary

The original HIA joint frame owner now passes 373 actual host-native calls through
its two-object owner/PMM graph: 28 successful calls and 345 expected refusals.
The independent saved reader replays every complete input and output, reconstructs
the full linked text, and rejects nine semantic corruptions without executing
the subject or compiler again.

This closes the ordinary component gate for reservation, abort and handoff.
The production continuation is the real reserved-memory provider/caller sequence,
eight-page materialization, terminal mapping publication and retirement of the
old address space. The default remains runtime105. The whole Linux acceptance
inventory remains pending.

## Original HIA and compilation

The driver uses the original qualified compiler restoration, the original
`compile_twice` and `admit_and_link` paths, and the existing `observe_generic`
sealed native execution gate. It does not alter the HIA implementation or the
static builder's execution guard. A public-entry adapter preserves the complete
original body and is checked by the inverse transformation.

| Input or output | SHA-256 |
| --- | --- |
| Joint owner HIA source | `eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5` |
| PMM HIA source | `d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c` |
| Owner native object | `3631fbf4eeeeee8e82977a9f5f5293aa55c9c36cfa7941b82435fee47839623b` |
| PMM native object | `e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7` |
| Complete linked shared object, 84,672 bytes | `a21deeb0fff63240fb76dd02ceea48ff289788a0aac666a0511e9351220bc52b` |
| Complete linked text, 73,634 bytes | `76b7e5b20dc51329960520972a2284dd1fe4a5c4522293c599e81346408516c0` |

The graph contains two objects, five ABI records and one rel32 call relocation.
Four subject compiler invocations produce the two byte-identical compilations;
one separate Core compiler invocation produces the original execution gate.
All ten command receipts, including the linker and symbol observations, are
retained. The owner exports accept six machine words and return a complete u64;
the provider's u32 ABI is checked separately. The native gate records Linux
memfd seals 15 and compares all 73,634 loaded text bytes before and after every
subject call.

## Complete call matrix and independent state model

| Group | Actual calls |
| --- | ---: |
| Busy owner refusals | 32 |
| Capacity boundaries | 8 |
| Seven nine-step lifecycles | 63 |
| Metadata validation | 5 |
| Old-magic refusals | 3 |
| Pool inputs and boundaries | 120 |
| Receipt validation | 64 |
| Shape validation | 54 |
| Snapshot validation | 8 |
| Stale receipt refusals | 8 |
| State validation | 8 |
| **Total** | **373** |

The export totals are 132 reserve calls, 124 abort calls and 117 handoff calls.
Successful results comprise 14 reserves, seven aborts and seven handoffs.
Each of seven layouts executes a nine-step lifecycle; 56 calls consume the
actual predecessor's state rather than a newly synthesized replacement.

The independent reference model predicts every byte in the complete 256-byte
receipt, 4,096-byte PMM metadata, and both 4,096-byte snapshots. The native
observer also checks the complete read-only pool and handoff metadata, guarded
logical ends and mapping canaries. It compares the full u64 result, including
refusals with nonzero high words. Complete loaded text is observed before and
after every call.

These are host-native executions over owned byte roots. The run performs zero
guests and claims no physical frame access. Private execution scratch is not
presented as complete persistent-state semantics. Whole-image stack limits,
real provider ownership, publication and global old-address-space revocation
remain production integration requirements.

## Saved verification and corruption controls

The saved reader inspects 7,996 files, including 172 original source inputs and
3,422 restored toolchain files across all 13 profiles. It binds the two objects,
five ABI records, original gate identity, all ten command receipts and exact
rel32 bytes, and independently reconstructs the entire 73,634-byte text section.
It verifies all 373 observations against independently regenerated plans and
the byte model. It does not load the shared object, call ctypes, run the linker,
execute the gate, compile HIA or start a guest. Historical loaded-memory records
remain historical observations.

Nine controls modify complete copied observations and refresh the affected
artifact, mapping and receipt identities before invoking semantic replay:

1. Incorrect handoff stage.
2. Wrong shadow frame selection.
3. Wrong arena index.
4. Abort without restoring metadata.
5. Corrupted abort before-snapshot.
6. Truncation of the high 32 status bits.
7. Changed pool tail.
8. Reaccepted call after terminal handoff.
9. Metadata mutation during a terminal refusal.

Every control reaches the independent semantic checks and is rejected. A
simple artifact hash mismatch does not count as a semantic-control success.

The pure reference suite passes 16 tests and parses its three implementation
files. The saved-reader suite passes 18 tests, including metadata, ELF, status
width and semantic-control cases, and parses its two implementation files.
These pure suites add zero compiler, native-subject or guest execution.

## Reproduction

Run from a complete checkout with Python's isolated, no-site, no-bytecode flags.
Every output below must be a new absolute directory outside the checkout.

```sh
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output /absolute/fresh/toolchains
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only /absolute/fresh/toolchains
python3 -I -S -B tests/test_disk_init_exec_joint_frames_native_reference_v1.py \
  --output /absolute/fresh/reference-tests
python3 -I -S -B tests/test_saved_disk_init_exec_joint_frames_native_v1.py \
  --output /absolute/fresh/saved-tests
python3 -I -S -B tools/run_disk_init_exec_joint_frames_native_v1.py \
  --toolchain-report /absolute/fresh/toolchains/report.json \
  --output /absolute/fresh/native
python3 -I -S -B tools/check_saved_disk_init_exec_joint_frames_native_v1.py \
  --native-report /absolute/fresh/native/report.json \
  --output /absolute/fresh/saved
python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --verify-only /absolute/fresh/toolchains
```

The [dedicated workflow](../.github/workflows/exec-joint-frames-native-v1.yml)
runs these stages, preserves the original evidence modes in an archive, and
reads back every archive member before upload. Its sparse checkout covers all
172 observed source inputs and the three original restoration catalogs. The original ROG execution and saved replay are retained below; the independent
hosted reproduction has its own completed job and artifact.

## Original retained records

The ROG evidence root is
`/home/qian-qi/heptakernel-945ef59a0b3c`. These records describe the actual
completed executions, with their original source closures and command outputs.

| Record | Bytes | SHA-256 |
| --- | ---: | --- |
| `exec-joint-frames-native-r1/report.json` | 244928 | `a262b0a05996a2d435701ead6deee52e6aac31532286821672de9a63fee85fdf` |
| `exec-joint-frames-saved-r2/report.json` | 67398 | `650992c4692adac4d6455b87e9c97ac0d9e10a19f18916e692d84cd1a0e30cb7` |
| `exec-joint-frames-python-r1/report.json` | 1313 | `1eea0b059d199d790e4f6b244dbce0a9c6043f62e39e415c4184f46330a71757` |
| `exec-joint-frames-saved-python-r2/report.json` | 683 | `64b94fc324be5eece561cd2efa34f2bf78c5b716a0b4ad78c91a01644c3547bc` |
| `exec-joint-frames-saved-python-r2/delivery.json` | 7964 | `44a9d337256bf5acd571b9d7bb4f5e8ba3c0712543c6ff9e1becd95598cd379f` |

The native durable job `1a2d594e668-2493-cb3` and saved-r2 job
`1a2d5a4f04f-2493-dd1` both complete successfully. The saved-r2 job has
exit code zero, complete durable output and empty stderr.

The original saved-r1 failure remains intact. Its checker incorrectly required
a restored archive member's 0644 mode from a Git working-tree catalog stored
with mode 0600. The corrected reader follows the original restorer's catalog
bytes/SHA semantics. Working-tree file modes remain bound by the original
source-input records, and all 3,422 restored file modes are still checked.
The native report and original execution inputs were unchanged.

The independent read-only review at
`read-only-audits-r1/joint-frame/review.json` has SHA-256
`0fdbc734e1bb9c3360d6685f41d05999ec3d07f50109c251c14b6613b3e337f3`.
It finds no blocking defect in the bounded component gate. Its counter
qualification remains relevant on failure: the driver's successful-call count
is incremented after semantic checks, so attempted and returned counts in an
interrupted or failing run must be read from the individual case receipts.
This completed run has all 373 attempted calls returned and verified.

## Independent hosted reproduction

[Hosted run 53277891830](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53277891830)
at commit `89414d6ec38a046629caa839331b9007b96b6812` completes successfully.
Job `164993581773` restores all thirteen compiler profiles, passes both pure
suites, freshly compiles and runs the 373-call original graph, then independently
replays all 373 calls and rejects all nine semantic controls. The saved reader
adds zero compiler, subject-native or guest execution. Final toolchain readback
and complete mode-preserving archive verification also pass.

The hosted archiver reads back 8,372 members. Its
[original artifact](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53277891830/artifacts/18457922842)
is `exec-joint-frames-53277891830-1`, ID `18457922842`, 32,148,921 bytes,
with uploaded ZIP SHA-256
`8f32a156dda0939486526f58872d9179a10bcb6c9a68e463dcf8d3821995a532`.
These observations come from the completed job steps, original job log and
artifact metadata; no additional local download is claimed. This independent
execution repeats the original scenario coverage.

## Next integration

Compose the qualified owner with the real frame provider and
[privileged eight-page materializer](exec-materialize-guest-v1.md). Preserve the
actual reserve receipt through each stage. On abort, restore the complete
metadata snapshot and retain ownership of every still-live frame. On success,
publish the new mapping before retiring the old address space, and verify the
complete composed stack and original workload matrix.

The acceptance flags remain `runtime_qualified=false`,
`default_runtime_adopted=false` and `full_linux_acceptance=HOLD`.
The 17 whole-system gates, 422 syscall rows and 659 source-family obligations
keep their existing statuses.
