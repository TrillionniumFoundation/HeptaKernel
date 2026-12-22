# Six-object directory FD device guest — 2026-12-22

**PASS for the bounded component/device campaign.** Four actual PC/Q35 boots
run the unchanged typed directory FD owner together with the original privileged
virtio snapshot and four ordinary directory providers. All authoritative state,
output, loaded image and native text observations pass. The
[implementation contract](../../docs/native-ext2-dir-fd-owner-guest.md) describes
the retained lifecycle and its scope.

The successful cohort is `ext2-dir-fd-owner-guest-r3`; R1 and R2 remain complete
failed cohorts in the same archive. Default runtime integration is false and
full Linux acceptance remains **HOLD**. These owner calls are internal guest
entries, not a claim of CPL3 syscall-217 or faultable-usercopy qualification.

The subsequent [R4 current-closure capsule](current-closure-r4/README.md) freshly
passes the same four boots after upstream added an unrelated toolchain-lock
input, expanding the exact closure from 95 to 96 files. It preserves the root's
strict refusal of the historical R3 report under that expanded checkout. The
three original capsule files documented below remain byte-identical; their
counts and identities describe R1–R3 only.

## Successful native campaign

| Observation | Actual result |
| --- | ---: |
| Guest boots, PC/Q35 over two images | 4 |
| Directory-owner entries | 160 |
| Privileged HIA snapshot entries | 4 |
| 512-byte device sector reads | 40,964 |
| Subject-object compiler executions | 12, two per object |
| Core gate compiler executions | 1 |
| Native prelink-gate entries | 1 |
| Whole owner-context bytes compared | 213,790,720 |
| Whole output bytes compared | 655,360 |
| Whole loaded-image bytes compared | 20,973,568 |
| Whole loaded native-text bytes compared | 1,009,876 |
| Actual-trace observer refusal controls | 7 |
| Bound source inputs | 95 |

Each of the four 40-call histories keeps its canonical graph and owner context
in place. It covers alias/shared cursor behavior, independent open, CLOEXEC,
replacement, nonfinal/final close, generation-advancing reuse, complete reopened
enumeration, repeated EOF and explicit refusals. The real 1-KiB-block ext2 root
contributes 81 complete records; the independent tombstone image contributes
three. Each is run on both boards. Eight bounded output requests accommodate
variable-length names and also check stable EOF state.

Both compiler outputs for every object are byte-identical. The ordinary native
gate admits five objects, 12 ABI records and five external calls. The separately
bound privileged snapshot is the sixth object. Complete object text and allowed
relocations are checked in both ELF64 and converted ELF32 load images and again
against the actual loaded guest text. No original HIA owner/provider is changed.

## Independent saved verification and archive readback

`ext2-dir-fd-owner-guest-r3-saved` passes a separate source/tool/artifact check and
re-observes all four original traces and 160 original owner entries. **It makes
one additional native prelink-gate call.** It makes zero new subject compiler,
directory-owner, device snapshot or guest calls. That gate call is distinct from
the successful fresh campaign's gate call; saved replay does not add guest or
owner execution credit.

The repository-local [archive readback](archive-readback.json) is a separate,
pure file operation: it rereads every compressed member and checks its byte
length and SHA-256 against the [manifest](manifest.json). It performs zero
compiler, gate, owner and guest calls. All three copied capsule files are byte
identical to the original validated delivery.

## Complete evidence and identities

The [summary](summary.json) records the exact counts and original report hashes.
The [raw evidence archive](raw-evidence.tar.xz) retains 707 files containing
397,589,508 original bytes. Its compressed size is 1,725,248 bytes.

| Artifact | SHA-256 |
| --- | --- |
| `raw-evidence.tar.xz` | `af22da8ded04ce23a42447f428170d44f9cab9dec6a24b897c4158a1163a5622` |
| R3 successful report | `6bc18b821a9798d298dd1bd2751c8c30f96323ca4db7de834b79332eb3e06a68` |
| R3 saved verification report | `880cffc42b99aa7046fd67257c7b5417eaa8f858eb31f4609e10b8cca66ad0b2` |
| Unchanged `ext2_dir_fd_owner.hepta` | `28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700` |

Archive roots retain the three original execution directories, the independent
saved verification, both failure diagnostics and the reference-only request-plan
preflight. Each execution directory includes original source inputs, compiler
outputs and command/status logs, admitted objects, linked images, read-only disks,
full raw traces, QEMU logs and original reports. Historical absolute paths remain
as captured; artifact bytes and reports are not rewritten to relabel a generation.

## Preserved failures

| Cohort | What happened | Guest execution credit |
| --- | --- | --- |
| R1 | The workspace filesystem ran out of space. The final guest marker was present, but the trace lacked 5,026,531 required bytes. Whole-context observation refused call 29. | One actual process; zero qualified guests. |
| R2 | All 34 returns, complete contexts and outputs in the first PC trace matched their independent predictions. The extra EOF assertion refused a stimulus plan containing only two positive-sized output requests; the real root requires three positive batches. | One actual process; zero qualified guests. |
| R3 | Exact trace-size admission and the expanded, independently preflighted 40-call input plan passed on both images and both boards. | Four actual processes; four qualified guests. |

Across all three cohorts, six guest processes ran. The 160 successful owner
entries belong only to R3. The R1 trace-length correction and R2 stimulus-plan
correction change observation/input handling; the original HIA implementation
and compiler providers remain unchanged.

## Reproduce

Use the explicit fresh and saved targets in
[`tools/ext2_dir_fd_owner_guest.mk`](../../tools/ext2_dir_fd_owner_guest.mk) or
the direct CLI in the implementation contract. Each output directory must be
new. Fresh execution needs the original qualified Core, Kernel, Views, Disjoint
and captured QEMU runtime inputs. The saved CLI uses the original bound inputs
and includes the additional native gate call described above.

The outer default kernel still needs exclusive canonical-owner adoption,
pathname lookup, syscall entry/return, field-ordered faultable copyout, mount
lifetime and concurrency integration. The capsule does not promote those gates.
