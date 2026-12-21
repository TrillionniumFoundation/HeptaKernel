# Completed native VM-transition host qualification

The R3 campaign completed all seven stages with exit code 0 on 2026-12-21.
It uses the workflow entry published in commit
8350a315a9ebf784b3a67cff4ccbba3d16c375e4.

| Stage | Observed result |
| --- | --- |
| Native compilation | 44 empty-PATH compilations; 8 native gate admissions |
| Graph | 8 objects, 7 retained original providers, 15 exports, 26 records, 14 relocations |
| Stack analysis | All 15 exports passed; maximum 65,104 bytes within the unchanged 65,536-byte limit |
| Prepared inventory | 6,136 independently prepared entries |
| Actual HIA host calls | 6,136 attempts and verified returns: 1,444 prepare and 4,692 validate |
| Lifetimes | 14,100 distinct allocations, 4,308 root reuses, 4,684 completed lifetimes |
| Saved replay | 14,151,775,704 payload bytes plus 4,712,448 guard bytes fully replayed |
| Final state | Zero live roots; complete source identities unchanged |

Dormant-root replay additionally covers 11,844,096 payload bytes and 53,248 guard
bytes. The saved replay performs no additional subject calls. Original provider
calls are not independently added to the 6,136 count.

The exact report records category counts, source and object pins, complete
journal identities, native/prepared/host report identities, commands and phase
durations. Raw journals and reports remain in the recorded ai395 directory.
Earlier interrupted or cancelled runs contribute no passing execution credit.

This closes the stated ordinary host behavior campaign for conditional VM
transition proposals. It does not establish physical-page operations, an actual
VM commit, default syscall completion, whole-image stack compatibility or guest
execution. Runtime qualification remains false and whole-Linux acceptance HOLD.

See [the host behavior guide](../../docs/native-default-task-domain-vm-transition-host.md)
and [the main-entry checks](../default-task-domain-vm-transition-main-entry-20261221/README.md)
for the retained reproduction pipeline.
