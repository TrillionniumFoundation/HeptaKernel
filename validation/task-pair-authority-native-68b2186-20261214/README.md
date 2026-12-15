# First native compilation of the protected task-pair owner

## Exact observed checkpoint

Source `68b2186eda931bf770e548516a389ffe6ab6a7a0` compiled and passed the original ordinary prelink gate, complete linked-text verification and standalone stack analysis at 2026-12-14 20:25:03.598 through 20:25:07.102 UTC. The command returned zero in 3.504 seconds, with empty stderr and strict clean Git status before and after. The original report says `COMPILED`. This checkpoint executed zero new owner entry points and zero guests; it establishes no actual task exit or wait syscall yet.

All 175 declared inputs were captured and compared with their complete bytes, SHA256 and exact Git blob in the source commit. The new source is ordinary HIA using the existing disjoint profile. No compiler lock, existing provider, shared runtime source or stack budget changed.

## Native graph and original object custody

The three ordinary objects were each compiled twice with empty PATH. Both outputs for each object were identical. The new caller is 58,328 bytes, SHA256 `6b67f5271995181c8fe9ed83c22715bbe952f89a75660508961b149775ddaf3a`; its complete text is 55,297 bytes, SHA256 `ea6d680a58f7cf80ed5b49af7c5b171b67dcc1c2e88cdd9686657d1e9de1bcdf`.

The original raw wait4 object remains SHA256 `f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450`, and the original terminal/wait owner remains `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb`. Both whole objects and all five original exports are preserved. The sealed unchanged capacity24 gate admitted three objects, twelve ABI records and four external relocations. The linked graph has eight exports and the exact 3,936-byte concatenation of all original ABI sections. Only the four declared rel32 displacements differ in loaded text.

The exact linked library is 111,688 bytes, SHA256 `535701e50fafc2f4bcb853dfcdbda8665ca46c14d345f1e76b0bf0de62d845ca`. It was not called as a task-pair subject in this checkpoint.

## Standalone stack result

The unchanged checker and policy analyzed every complete export graph. The reserve remains 4,096 bytes and the capacity multiplier remains 3.

| New entry point | Export bound | Bound with one return | Required capacity |
| --- | ---: | ---: | ---: |
| Pair initialization | 7,528 | 7,536 | 26,704 |
| PIT frame capture and selection | 11,160 | 11,168 | 37,600 |
| Syscall dispatch, terminal publication and wait completion | 18,120 | 18,128 | 58,480 |

The largest requirement fits the standalone 65,536-byte limit. These values do not replace complete boot, fault, syscall and IRQ path measurements in the future guest. Those fixed allocations remain 65,536 / 16,384 / 262,144 / 262,144 bytes. No old APIC task-stack assumption is reused.

## Retained original evidence

`complete-evidence.tar.xz` is 753,984 bytes, SHA256 `ca4788b3f74d9a927246a0e569e50fd9a33f084f1707ac5db8c0f4701166fc1c`. It contains 255 retained files plus its complete manifest: all 203 native-output files, all 47 files in the existing disjoint producer directory, the exact core compiler, original command records and logs, and the source binding. Original member bytes and file modes were read back independently. Executable compiler modes are preserved.

The disjoint producer's older rebuild report is retained for provenance. Its historical successor rebuild count is not a new component result. This checkpoint compiled each of the three ordinary objects twice; the original native prelink gate retains its own construction/admission artifacts separately. Archive creation and readback execute no compiler, owner or guest. The gzip report decompresses to the original report without editing its paths or values. Host linker/decoder binaries are identified in the original report and are not redistributed here.

## Remaining execution and integration work

The authored owner now has a real protected registry, stored continuations, an EXITING transition before publication, removal from the ready bitmap, original raw wait/terminal/consume imports, and a bounded HIA four-byte status store. Compilation does not establish that these are connected to actual CPL3 entry frames.

The guest still must bind the actual CR3, TSS.RSP0, descriptor/entry stack, frame order, current slot and supervisor-only parent-page alias; preserve all original objects through the boot image; measure all four complete stack paths; then observe both wait-before-exit and exit-before-wait timelines with normal allocated buffers. The departed child must not resume its ordinary post-exit store, and the real saved parent continuation must receive PID/status and later ECHILD.

Fork, PID reuse, resource reclamation, general faultable copyout, SMP wake queues and the default disk runtime's syscall61 remain outside this checkpoint. `runtime_qualified=false`, `full_linux_acceptance=HOLD` and `full_hia_rewrite_complete=false` remain explicit.
