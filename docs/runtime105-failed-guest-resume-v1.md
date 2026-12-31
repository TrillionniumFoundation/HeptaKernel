# Resume runtime105 guests from the original completed build

## Completed restored qualification

The subsequently completed v3 restored execution and independent semantic replay both passed. Durable job `ai395/1a2cbb07187-13a23-38e9` recorded 24 guest boots, 696 actual syscalls and 696 completed returns, with 16 successful user-entry observations and 8 early user-entry refusals. It performed no new HIA kernel compilation; aggregation did not reissue clock admission.

The original execution and aggregate reports, completion JSON, and full 95,460,968-byte archive are preserved in [the completed qualification capsule](../validation/runtime105-restored-guest-complete-20261231-a10c/README.md). The archive SHA-256 is `ca840073748bf7498adbe526173cb4b09c681ee72e80f7ddde1e6f0393f891ff`. All original archive members and all 617 build sources passed final readback. Default adoption remains a separate procedure.

The historical failed workflow and original BUILT reports below remain unchanged; the successful restored qualification is a distinct recorded execution.


## Successful restored CI and preserved artifact

[CI run 52949703838](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52949703838), attempt 1, completed successfully at source `b8dd79cc6c2f91ff1b46644b204bcc1362bc8723`; job `163936039057` completed every step. Its restored runtime105 execution records 24 guest boots, 696 syscalls and 696 completed returns, with 16 successful entries and eight early entry refusals. This is a distinct CI campaign from the completed ai395 campaign above. Both original results retain their own identities.

The [complete successful CI capsule](../validation/runtime105-restored-guest-ci52949703838-20261231/README.md) preserves the original artifact ZIP, ID `18326623437`, as 93 contiguous parts plus 26 original sidecars. The ZIP has 96,962,344 bytes and SHA-256 `a4c1efabca570808741cfa5cda6029078857287a9171a8930d2483329be32948`. Its original tar is 95,785,944 bytes, SHA-256 `a43860e71d7d68545dbac6b5ffe27cdb739c66a5460d575ff5292b28bf4a1f32`.

The unchanged strict reader verified all 5,697 members and 633,719,842 raw file bytes, including sizes, modes, the complete XZ stream and tar end. A separate source-parts reconstruction recreated the exact ZIP and reverified every member. Those two readbacks ran no compiler, native subject or guest. The retained restore script verifies the fixed parts and archive as data.

After the H tunnel disconnected during Git transfer, one recovery download from the same authorized GitHub artifact supplied the missing last nine parts. The complete downloaded ZIP and each missing part matched the original fixed identities. The prior 84 parts and 26 sidecars were unchanged. [recovery-download.json](../validation/runtime105-restored-guest-ci52949703838-20261231/recovery-download.json) records that one new download; the older frozen reports retain their historical `new_downloads=0` values. No signed download URL was retained, and the member reader, reconstruction, compiler and guest campaigns were not repeated for this recovery.

The original failed run and BUILT reports below remain historical failures. Main-default adoption is recorded separately in [the runtime105 adoption guide](runtime105-restored-default-adoption-v1.md); preserving this successful CI artifact creates no additional adoption or whole-Linux qualification.

## Observed input and current consumer

Production v3 run
[52919358826](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52919358826),
source `3f3b5eccbcb210ed7e6414c212cddbf54201c3e3`, completed the original
runtime101 through runtime105 build, process-cleanup controls, and qualified
QEMU restoration. Its execution step failed before any guest at
`disk_init_user_entry_runtime_provider_v1.verify`: the provider read
`anonymous["physical_binding"]`, which the original anonymous schema does
not contain.

Commit `bd59ba5f9b0430b362f99fdeb8282e9ee75e040c` already repairs this consumer
contract. It compares the memory and paging physical proofs with the top-level
proof, then compares the complete paging configuration with the anonymous
configuration. The original recursive composition verifier, both images,
native prefixes, transports, and all four stack gates remain mandatory.

This lane retains that published provider and its existing 39-case metadata
regression. It adds a separate complete diagnostic restorer, an explicit
restored-execution clock admission, and a consumer CI workflow. The completed
original build can reach the actual guest matrix without another runtime101
through runtime105 compilation.

## Fixed original identities

| Input | Bytes | SHA256 |
| --- | ---: | --- |
| Artifact ZIP, ID `18319201391` | 88,518,744 | `4ad92a66db99d0a34cfd59f5b163e9ebbcb86afeeb8cf2e1dc5d0cf2d7401b3e` |
| `production-kernel-entry-v3-52919358826-1.tar.xz` | 71,779,236 | `61899e1cc6fe9975d259bc9ca329f48493b867d0e2c57c9b0a4d3118077b9970` |
| Complete original index | 16,739,092 | `0b87448737761311dd00f2c63220005460f5737d465ed34981b602cd87859605` |
| Original runtime105 build report | 6,907,194 | `f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47` |

The archive has 34,448 members and 1,159,426,413 file payload bytes. The original
run remains failed; the original runtime105 report remains `BUILT` with zero
guest executions. These transport identities do not establish guest success.

The independent index/report/payload identities above were also recovered
from the already published `runtime105-provider-preflight-20261231` diagnostic
capsule. Its unchanged full runtime105 report confirms that the build has 617
source inputs, the provider is absent from that source closure, and the six
saved build tools match the original Debian lane. These facts are checked
again against the complete original archive by CI.

## Restoration boundary

`restore_hia_runtime105_failed_guest_diagnostic_v1.py` admits one fixed
run/artifact pair. It requires current GitHub metadata to describe the exact
completed failed main-branch run, source commit, artifact ID, name and ZIP
digest. The complete ZIP, both ZIP members, original index, runtime105 report,
member count and payload count are separately pinned.

Before restoration, the reader validates every indexed path/type/mode and
the entire XZ/tar stream, including both end markers and every member payload.
It uses the unchanged strict archive reader and descriptor-relative exclusive
writer. It restores original absolute paths and rereads all bytes and modes.
Original context/build/report relationships and the exact provider traceback
are required. All six saved tool paths, sizes, and hashes must match locally.

The strict successful-checkpoint selector is unchanged. This diagnostic
restorer never labels the failed workflow a successful checkpoint and never
rewrites an original report, source snapshot, object, or image.

## Consumer source admission and execution

`hia-runtime105-failed-guest-resume-v1.yml` checks out the exact old source
commit using the original production workflow's sparse source/capsule scope.
It compares all 617 original build sources with both their saved identities
and copied bytes/modes. It requires that the consumer provider is absent from
the original build closure, then installs the published provider repair and
the new restored consumer, clock module, reversible author, diagnostic readers,
and regression. Each new path must be absent from both the original checkout
and the original build closure. All 617 original inputs remain byte-identical.
The old provider, new provider, new consumer sources, Git source identities and
complete source-admission receipt are retained separately.

The original checkout predates `restore_hia_runtime105_failed_diagnostic_v1.py`.
Its unchanged published file is also installed as an explicit consumer dependency.
The new reader reuses its existing `write_member` helper, which imports the
strict checkpoint reader already present in the fixed checkout. This added
dependency must be absent from all 617 original build inputs and is retained
with the complete consumer source identities.

The existing metadata regression uses both complete original report
dictionaries from its fixed fixture. Its recursive composition stub is
explicitly limited to metadata tests; the fixture's original report bytes
must also equal the newly restored originals. This stage supplies no native
execution or guest qualification. The workflow then reverifies the entire
original qualified-QEMU capsule and runtime with its original reader.

`run_disk_init_user_entry_restored_runtime_v1.py` has a separate qualification
schema and requires one complete `--suite all` execution; smoke or split-suite
execution is rejected. Its full source is reversibly derived from the pinned
37,383-byte original runner. The author checks both directions and the complete
previous derivation. The original machine validator, case generation, counts,
source pins, snapshot checker, guest launchers and semantic observers remain
unchanged. The 19 explicit edit groups add clock admission and consumption to
six functions while retaining every other complete function verbatim.

All 12 runtime, 4 anonymous memory, 4 mprotect, and 4 usercopy cases must pass.
A separate aggregate process replays their original semantic observers.
Completion requires exactly 24 cases, 16 successful user-entry observations,
8 pre-entry refusals, and unchanged original functions. No HIA compilation or
kernel-image relink is invoked. Guest workload fixtures use their original
host tools. These fixture compilations are not HIA kernel compilation.

## Explicit restoration across clock domains

The original image freeze is `5291179067774` in its producer's unrecorded clock
domain. A new host's monotonic value cannot be ordered against that number.
Waiting until its uptime happens to exceed the original value would not repair
this missing relationship.

The independent clock consumer first revalidates the restoration receipt, the
fixed failed-run metadata, original tar/index identities, complete restored
tree, and original build report. It calls the actual complete provider with
the pinned published repair. It then reads both original ELF identities,
records a new local freeze observation, and reads both identities again.
Verification, both image readbacks, and the new observation must lie in one
unchanged boot/time-namespace domain and have strict local ordering.

The domain records the Linux boot ID, current time-namespace device/inode,
child time-namespace device/inode, offsets, and the actual monotonic clock
implementation. Linux exposes `timens_offsets` for `time_for_children`; the
consumer therefore requires current and child namespace handles to match,
both before and after reading offsets. Missing namespace interfaces or a
changed/different namespace are rejected. No offset is written.

The saved admission binds the original report, full original provider-view
digest and saved view, restoration receipt, both actual ELF identities, new
clock source, provider source, old timestamp, new timestamp, and clock domain.
Original reports and the nested executable view retain their original bytes
and timestamp. Only the explicit execution view's top-level freeze refers to
the newly observed local freeze. The original ordering predicate then compares
the guest program and launch observations against a freeze in their own domain.
Every case records that domain, which is rechecked before and after its actual
guest execution.

Aggregation accepts exactly one complete execution and consumes its existing
admission and projection. It never calls admission again or creates a new
freeze. Historical replay can occur in a different current boot, but still
requires every saved case to bind the same recorded domain and every original
report, source, restoration and image identity to reverify. The source author
and regression check that aggregation cannot reissue a clock admission.

The new regression explicitly separates synthetic metadata rejection controls,
actual regular-file content drift, full source inverse derivation, and an
isolated real Linux namespace attempt. A platform-denied namespace attempt
records its actual error and supplies no dynamic namespace-rejection credit.
None of these controls supplies full provider or guest credit; those require
the subsequent actual restoration and guest workflow.

## Evidence and qualification boundary

Success and failure retain exact command arguments, complete streams, exit
codes, `time -v` observations, cgroup/process resources, source snapshots,
original archive members, and new execution artifacts. A final full-tree
readback checks that every original archive member and all original build
sources remain unchanged. A mode-preserving archive is completely reread
before upload; packing failures retain available diagnostics separately.

At source publication, this new workflow has source and regression evidence.
Its saved-build and guest outcome must be read from its actual CI execution.
A successful new completion report qualifies only the original runtime105
24-case matrix under the recorded consumer. It does not promote the default,
qualify the unexpected-return guest path, establish generic Linux
compatibility, or establish full Linux acceptance. Existing default-adoption
and successful-checkpoint gates remain separate.

The unrelated remote download request `ai395/1a2cb6d5f1c-13a23-3026` was fenced
as `retired_unobserved`; its historical execution outcome remains unknown.
This new GitHub consumer records that state and does not replay the retired
remote request.
