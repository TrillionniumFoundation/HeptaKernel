# Fresh120 complete umask workload

The independently built and admitted runtime120 image passes all 19 original
umask workloads: 184 complete system-call returns, including 104 successful
umask calls. Independent saved replay passes all 22 semantic refusal controls.
The 744-file source closure remains unchanged before and after execution.

| Check | Observed result |
| --- | --- |
| Full sequences | Variants A and B on PC and Q35: four fresh guests |
| Direct transition observations | Fifteen separate PC/A prefix boots |
| Complete matrix | 19 guests, 184 returns, 104 umask calls |
| Fresh execution | 135.469935070 seconds |
| Saved replay | 48.702275091 seconds; zero new guests, HIA compilers, gates or subjects |
| Saved controls | 22 rejected changes; every change enters its complete observer once |
| Independent pure checks | 12 passed, including all 32 A/B prefixes |
| Source custody | 744 source identities, sizes and modes unchanged |

Every guest preserves the original stimuli and full-width arguments. Expected
state comes from the authored plan, executable and filesystem inputs. Checks
cover every returned register and user-page digest, the 65,600-byte owner,
complete system context, both allocator books, relevant page tables, retained
13,712-byte VFS context, 176-byte fs owner/adapter, 136-byte private request,
64/192-byte usercopy planning areas and all 24,576 initial allocated user bytes.
Immutable text, disk contents, loader retirement, descriptors, timer, CPL3
completion and exact QMP capture inventory retain their complete checks.

## Explicit process-identity route

The standalone original runtime109 umask oracle sends non-umask requests
through the ordinary dispatcher and predicts -ENOSYS for getpid. Fresh120
actually links object 26 from src/x86_vfs_frame_bridge.hepta. Its
native_vfs_frame_bridge returns PID 1 for low-32-bit number 39 before entering
the VFS packet/arena route. Its source SHA-256 is
25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6.

The new expected-value module derives the complete original oracle with two
explicit, reversible edits: require the connected image and apply that PID
route. The identity branch preserves the previous private VFS packet and
arena. A second independent prepared-state model compares every output byte
and every row against this derived oracle. The original fs owner, private
request, canonical VFS state, stack and code also compare directly with the
unchanged original oracle. All non-PID public returns remain identical.

The derivation specification also recovers the complete original observer,
controller and saved-reader sources. Original module functions and globals
remain in place. The complete fixture custody, source-only import authority,
isolated metadata readbacks, process restrictions and dump inventory survive
the derivation.

The 22 controls alter fs identity/revision/masks/request/reply/opaque state,
four prefix observations, prepared owner and staged ledger, final page-table
entry, retained capture and usercopy tails, complete context tail, a returned
register, canonical VFS state and immutable text. Each altered capture receives
an updated byte identity before semantic checking. Original evidence remains
unchanged. Permitted hardware A/D changes retain their separate default/shared
campaign qualification.

## Reproduction

Run from the repository with fresh absolute output directories:

~~~sh
python3 -I -S -B tests/test_disk_init_prepared_runtime120_umask_v1.py -v
python3 -I -S -B tools/author_disk_init_prepared_runtime120_umask_v1.py --check
python3 -I -S -B tools/run_disk_init_prepared_runtime120_umask_guest_v1.py \
  --build-report /evidence/fresh120/report.json \
  --saved-admission /evidence/admission/report.json \
  --qemu-runtime /evidence/qemu/runtime \
  --output /evidence/umask-fresh
python3 -I -S -B tools/check_saved_disk_init_prepared_runtime120_umask_v1.py \
  --report /evidence/umask-fresh/report.json \
  --output /evidence/umask-saved
~~~

The build and admission inputs must be the complete successful original
fresh120 reports for the selected images. Saved checking performs three
isolated metadata readbacks and no new guest execution.

## Complete evidence

| Record | Bytes | SHA-256 |
| --- | ---: | --- |
| Fresh 19-guest report | 13,359,184 | fb51341fb855bb6369b3e47c51dbf0129b55673bcf9704b3d7531b54cbcfb228 |
| Saved 22-control report | 360,436 | 30b010e72a879329d8900f1c87ba5fb5becb9540597cd7b25319c6f15b257c60 |
| Root execution report | 6,345 | 2e4813484f801fac8ca431228934d1f64f7fc8748761f15d416f0c45c7dd220c |
| Complete archive | 55,478,272 | 7254482853f5e0a9c049d556768e6b8a06c50e897dff95d8fceb219b68d22ae4 |
| Member index | 1,514,056 | 2809cc9dff55d75d47a70b1acd9e5b67e310ff16246fc67db97e5ee41f8bdbbe |

All 7,107 archive members independently match their complete original bytes,
size and mode. The archive retains full build, admission, guest, saved-reader,
source and diagnostic trees. Earlier failed pure checks preserve the original
PID-route mismatch and a test-only wrong saved-register offset. A separately
rejected source preflight preserves its original import-authority failure.
The successful controller uses the unchanged authorized cold-start entry;
its full workload runs in a new output directory.

Published execution, pure-check and archive receipts are in
[validation/prepared-runtime120-umask-r1-20270102](../validation/prepared-runtime120-umask-r1-20270102/).
The independent hosted workflow is
[prepared-runtime120-umask-fresh-v1.yml](../.github/workflows/prepared-runtime120-umask-fresh-v1.yml).
It freezes 817 explicit repository inputs and covers every one of the 744
campaign source inputs. A clean hosted job restores the released toolchains
and QEMU runtime, performs the original 368 compiler invocations and eight
native gates, then executes all 19 guests and the complete 22-control saved
replay. The original 61 default contracts remain, with 12 additional umask
derivation checks; the separate 48 planning and 59 admission checks also
remain. Complete evidence is independently archived before upload, with raw
diagnostics retained if archive verification fails.

The complete workflow passed static Bash/Python checks and its final data
checks passed against the actual local reports. The static review is retained
in [ci-static-review.json](../validation/prepared-runtime120-umask-r1-20270102/ci-static-review.json).
Independent clean hosted run
[53315989199](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53315989199)
passed at source commit 13fd7cc36ed492eaa622753085b3ba03de4ea64d.
It performed all 368 HIA compiler invocations and eight original native gates,
all 19 fresh guests, 184 returns and 104 umask calls, and the complete
22-control saved replay. The 73 default/umask pure checks and separate
48 planning plus 59 admission checks also passed.

The hosted archive independently read back all 12,040 members before upload.
Artifact 18473668993 contains 140,899,602 bytes; its GitHub digest is
224856aa5d534585d465c37eec9cc636045ff60a803ef23b17fe2d143917e5c2.
The complete job log and GitHub run, job and artifact records are retained.
The binary hosted artifact has not been downloaded and reverified locally.
The published [hosted receipt](../validation/prepared-runtime120-umask-hosted-20270102/passed-53315989199.json)
distinguishes those records from the complete local archive above.

## Production integration

This result supplies fresh120 qualification for the original 19-case umask
schedule. Bind it with the qualified default24, heap34 and shared35 campaigns
using the same build and admission identities. The historical runtime109
45-case campaign and its two original unconnected controls retain their own
image and evidence.

The repository still selects runtime105 through production-kernel-v3.
Production-entry integration and default selection require explicit execution.
Full Linux acceptance remains HOLD; all whole-system, syscall, architecture,
driver, filesystem and concurrency obligations remain in scope.
