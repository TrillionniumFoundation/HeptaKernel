# Bounded readv/writev qualification

Final status: **PASS for the stated finite RAM profile; full Linux acceptance
HOLD**. The runtime/source candidate is
`ee83d2e5934cdc4a1bc7ce57368ace7675469fc2`. Later commits add retained evidence and
documentation. Source binding compares all 105 frozen tracked inputs directly
with that commit; a dirty local checkout is disclosed in the receipt.

The implementation and interface are documented in
[`docs/vfs-guest-iovec.md`](../../docs/vfs-guest-iovec.md). The independent review
covers the new native HIA owner/model and original native evidence, not the
later bridge. It records zero new executions.

| Evidence | Meaning |
| --- | --- |
| `native-progress-report.json.gz`, `native-progress-artifacts.tar.xz` | Actual native 95 directed + 350 random full-state cases, 82 Linux raw calls, 16,555 corruption/shape checks, six protected processes and six compiled controls |
| `guest-report.json.gz`, `guest-artifacts.tar.xz` | Actual 18 PC/Q35 executions, 320 complete return frames and before/after canonical/user pages; 87-call Linux shared-OFD sequence |
| `supplemental-inputs.tar.xz` | The exact generated boot-case input omitted from the guest filename glob |
| `candidate-source-binding.json` | 105 source identities, 77 build-manifest inputs and 396 retained archive/object/raw-record checks |
| `environment.json` | Actual compiler and emulator identities, QEMU version and Linux uname |
| `private-buffer-audit.json` | All nine images' private transport spans are disjoint and inside owned supervisor memory; no extra QEMU runs |
| `existing-profile-preprocess-identity.json` | Complete assembly preprocessing for six old VFS profiles, with legacy and native return, matches the old base exactly when IOV is disabled; no extra QEMU runs |
| `independent-native-review.json` | Separate source/model boundary review and rehash of the ten original native inputs |
| `make-dry-run.stdout` | Both proposed Make targets resolve with the locked toolchain variables; this is explicitly a dry run |
| `qualification.json` | Counts, scope and SHA256 inventory |

The 18 accepted guest runs consist of two complete 99-call positive executions,
eight runs of four independently compiled source controls, and eight runs of
four transport controls. All completed calls are checked against the independent
expected canonical and user state. The raw frame archive contains 8,527,360
bytes of structured observation, not synthetic expected frames.

## Preserved failures

`first-guest-failure.tar.xz` contains the original PC failure at the first readv:
the new adapter attempted copies larger than the existing HIA copy owner's
4120-byte limit. It returned EIO with no publication. The adapter was corrected
to transport 96+4120 and 32+4096 bytes. The HIA iovec source did not change.

`second-guest-checker-failure.tar.xz` contains the first complete 99-call PC
execution with the corrected adapter. Its host checker incorrectly required an
unchanged canonical state for every zero-return syscall, including open(fd0),
close and seek. That condition was narrowed to zero-result vectored I/O and
negative results. Reanalysis of those originals matched all 99 frames and full
states without another QEMU execution. The final accepted 18-run campaign was
then executed with the corrected, frozen checker and is archived separately.

Neither failed campaign is counted as an accepted full campaign. The earlier
`progress.json` remains a historical PARTIAL record with zero guest executions;
`qualification.json` is the final bounded qualification. No queued CI run is
counted as executed or passed.

## Main candidate repeat

`main-integration.json` binds a fresh run from the `fcaf75f` main parent.
Both formal Make targets exit zero with all 105 original frozen inputs exact.
`main-originals.tar.xz` retains all 202 manifest-bound build, log and report
files plus the manifest itself; every member was rehashed after recovery.
The repeated native and 18-run guest campaigns cover the original bounded
scope, including 320 full integer frames and canonical/user-page pairs.
`main-static-review-originals.tar.xz` preserves 12 fully recorded candidate
versus main-parent preprocessing comparisons and six pinned Linux blob
identities. Its separate review explains the historical receipt's omitted
argv; none of these read-only checks adds runtime execution credit. The two
new syscall rows record partial progress; no full Linux gate or syscall
obligation is closed.
