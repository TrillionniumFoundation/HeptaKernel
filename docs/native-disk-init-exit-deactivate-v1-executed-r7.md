# Actual retained-resource exit deactivation: r7

The frozen r7 campaign builds a 104-object image and executes the new native
HIA owner after real process exit on PC and Q35. Four production-process
guests and two independent privileged-control guests pass. Separate fresh
Python processes also replay both saved reports successfully.

`native-disk-init-exit-deactivate-v1.md` is the earlier compilation-stage
contract, retained unchanged as historical documentation. It is not an input
to the r7 producer. This document records subsequent execution without
changing the frozen producer inputs.

## Exact accepted evidence

The retained root is `/home/qq/hka51f-exit-deactivate-v1-r7` on ai395. Durable
job `1a2b7362bac-d253-3d337` records five successful stages: build, guest,
controls, fresh-guest, and fresh-controls. Each stage returned 0. No result
from an earlier attempt is substituted for r7.

| Artifact under the retained root | Bytes | SHA-256 |
| --- | ---: | --- |
| `campaign.json` | 6,513 | `e2bda80c230dd59bbe676f893dc3097d79512b229d22dd57369f06c3ce524786` |
| `build-r1/report.json` | 2,187,439 | `851d69b6b0c4286b9671fc56223fb2d9067a02034163654b1002b0209a4e5216` |
| `build-r1/guest32.elf` | 2,535,796 | `e0f61727533d7cfdabda87c1662dbc18afd05742da2457992206e0b1c8c6faaf` |
| `guest-r1/report.json` | 3,842,667 | `45e03b252f289ee4866725bbe0af5c17d931305e55b3394739f8d097e2b81d65` |
| `controls-r1/report.json` | 848,597 | `d2d02b1b63cd1230ac3dd8bb1b80c0d3b07e813eefdecf71c093b6393126c829` |

The immediate 103-object predecessor is
`/home/qq/hka51f-callback-complete-guest-r5/build-r1/report.json`, 2,035,947
bytes, SHA-256
`021af66ff5b90ce88c259462316aa5d973e2e97c2e187a28d2bbcb54de5e0dab`.
The bound 102-object predecessor report is 3,245,702 bytes, SHA-256
`8bec5cefee810a03fb96619c7c43de76366b5c72c32eed1b5c5faba357102c5e`.
The new image retains all 103 whole predecessor objects, including the
unchanged callback completion owner, and appends one deactivation object.

## Actual execution

The four production-process cases are PC normal, Q35 normal, PC `exit(257)`
through syscall 60, and Q35 `exit_group(-1)` through syscall 231. Terminal
status is canonicalized to 1 and 255 respectively. Across these cases:

| Observation | Actual count |
| --- | ---: |
| Process guests | 4 |
| Native callback completion calls | 204 |
| Completed ordinary syscall returns | 202 |
| Terminal publications | 2 |
| Native deactivation calls and successful returns | 2 |
| Selected native calls with bound entry/return CPU records | 206 |

Both terminal guests preserve the process/VFS context, closed descriptor
state, execution pin, all six allocated user pages, user code/data/stack,
the original disk snapshot, device state, active syscall stack and kernel
descriptor roots. The new receipt, actual CR3, and all 3,072 page-table words
are checked. Only architecturally defined accessed/dirty bits of present
entries are allowed to vary; absent entries remain exact zero. Every low
user mapping is supervisor-only through the PML4 ancestor after the call.

The separate one-owner privileged fixture runs 11 independently initialized
cases on each board: success; occupied receipt; stale table argument versus
actual CR3; extra present PML4 slot; missing low user bit; user-enabled high
mirror; mismatched terminal status; mismatched terminal syscall; enabled PGE;
IF set; and an accessed bit in an absent PML4 slot. These are 22 actual native
calls, comprising two fixture successes and 20 admission refusals. Complete
before/after roots and actual CPU mode/argument/result records are compared.
The fixture is not counted as another production-process execution.

No actual PCIDE or LA57 refusal guest is claimed. No post-deactivation CPL3
fetch, read, or write attempt is included in r7.

## Verification boundaries

The actual compiler executes twice with empty PATH and `LC_ALL=C`; both
13,048-byte outputs have SHA-256
`b6ad31d1c78fd3802ba1a1fe5fe566c2524526b8e6766d5c54b345e4bb139e74`.
Image binding checks all 104 complete native objects, linked text,
relocations, metadata, exports, physical roots and the exact additive caller.
Boot, fault and complete terminal syscall stack proofs pass. The accepted
physical kernel end is `0x4d2000` and the new 64-byte receipt is `0x4d16b8`.
The new native owner's stack bound is 6,696 bytes. The maximum complete
syscall path remains 56,192 bytes; the enforced three-times-plus-4,096 margin
requires 172,672 bytes of the retained 262,144-byte syscall stack.

The qualified QEMU launcher is
`/home/qq/.heptakernel-active-6caa/cold-main-r6/qualified-qemu/runtime/run-qemu`,
SHA-256 `ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6`.
Its actual `usr/bin/qemu-system-x86_64` binary has SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Saved readers bind their exact source/snapshot/tool sets, launch commands,
QMP stop/dump/quit journals, immutable media, physical dumps and native CPU
trace ordering. Explicit QEMU stopped-before-execution notifications receive
zero execution credit and require an identical architectural retry.

Whole observations are canonical JSON values. This matters because an older
observer uses integer dictionary keys; JSON serializes those keys as strings.
r7 includes independent new-process replay, not only an in-memory comparison.
The r5/r6 actual runs and their older reader sources remain retained rather
than being rewritten into the final campaign.

The operation requires one BSP with exclusive access to the roots and no
other active processor, reentrant writer, NMI writer, or live process sharing
the user address space. The APIC BSP bit identifies the current processor;
it does not establish these exclusivity premises. Admission requires PGE,
PCIDE and LA57 disabled. There is no SMP invalidation claim.

Physical pages released: **0**. Allocator claims released: **0**. New tasks
published or reactivated: **0**. Post-deactivation CPL3 fault tests: **0**.
The active shared kernel stack and all resource owners are retained. General
process lifecycle, runtime default-profile replacement, and full Linux
acceptance remain **HOLD**. A separate child-image fetch-fault campaign must
not be retroactively included in this evidence.
