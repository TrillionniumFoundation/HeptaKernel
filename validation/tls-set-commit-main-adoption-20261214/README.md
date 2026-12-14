# Qualified kernel-TLS producer and normal SET component on main

This adoption starts from main `99ca32e030140534c606565167b9124070cff272`
and carries the exact source qualified by CI at
`b40130b28c552f72d8957ab654c136b874a9ab3c`.
The [original CI evidence](../kernel-tls-set-ci-b40130b-20261214/README.md)
belongs to run 49400449882 / job 152048511855. Its complete decoded API log and
printed receipt have been independently reread and matched to the Git files.

## Exact integration

The measured project closure contains 68 files: 52 existing main blobs are
identical, 16 paths are new, and no qualified input is overwritten. Two associated
authoring documents accompany those inputs. The original 12 failure-evidence
files, 19 local-PASS files and 17 CI-proof files are retained byte-for-byte.

All other existing main files are preserved except README and implementation
status, whose only changes add this component's result and clarify the earlier
base-only component's scope. The ordinary runtime, old checker sources, stack
budgets, released locks, acceptance obligations and previous evidence are
unchanged. The exact source inventory is in [source-adoption.json](source-adoption.json).

## Observed result

The fresh CI run produced four equal 928,263-byte native compilers, preserved 37
old privileged and 27 old typed objects, and newly executed 745 ordinary host
calls. All 35 original-header comparisons preserve the b610 predecessor's
return 2 / empty-output behavior. The two new isolated clear-operation objects were
compiled and inspected without host loading.

The original SET object was compiled twice: 10,496 bytes, SHA256
`5003864fe6c4543e10da670a7b4826e27715aa6dc7ca2a0934336ab3c4d0b75a`.
Two normal PC/Q35 boots made 256 actual entries, with 80 APPLIED and 176 refusals.
This includes selected zero and valid data selector 16 clearing, with 40 FS and 40
GS success observations. No refused current call authorized a surviving old
APPLIED receipt. The fixture bound is 19,024/65,536 under the retained threefold
plus 4,096 policy. The complete CI recorder reread 1,085 sources and 8,583 outputs.

Root separately matched all 1,085 source Git blobs against both immutable trees.
The 59 original local project-body bindings and 9 added CI-body bindings cover all
68 project inputs. The original 2.45 MB log and 2.29 MB receipt match the Git
payloads exactly. [root-ci-readback.json](root-ci-readback.json) retains the
checked identities and actual counts.

The 22.52 MB original CI ZIP is identified by its Actions artifact ID and
API/upload digest. The connector returned a download reference, but the offline
local executor prevented a root ZIP/member hash check. No independently
verified ZIP-byte claim is made. The complete separately attributed local
archive and both original failed attempts remain durable in this repository.

## Remaining qualification

This commit adopts a producer and bounded normal hardware component. The
default integrated runtime remains the 87-object qualified version; runtime98
has not been promoted. The component requires CPL0, active kernel GS, clear
IF/DF and its stated exclusion assumptions. Task authority, cache/immutable-plan
consumption, the real syscall 158 route, asynchronous atomicity, recovery and
real hardware qualification remain pending.

Source-qualified CI evidence is available before this merge. A fresh run on the
new main commit is still pending at commit creation and will retain its own
identity. Local, source-branch and future main execution counts stay separate.
Full Linux acceptance remains HOLD and full_hia_rewrite_complete remains false.
