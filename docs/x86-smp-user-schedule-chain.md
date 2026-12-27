# SMP scheduling profile comparisons

The [cross-profile test](../tests/test_x86_smp_user_schedule_chain.py)
checks deterministic results across 48 archived boots from eight
successive images. Each image contributes three PC and three Q35
captures. The test uses the Python standard library. From a checkout
containing the eight validation directories, run

~~~sh
python3 -IB tests/test_x86_smp_user_schedule_chain.py
~~~

Each profile also has a full replay procedure in the linked document.
That procedure rebuilds the guest and verifies every log and observation
against its independent model. The comparison here reads existing
archives, checks their size bounds, recorded hashes, declared image
chain and hardware timer counts, then compares the recorded scheduling
data. It launches no additional guests.

| Profile | CPL3 timer samples per boot | Change |
| --- | ---: | --- |
| [Fair](x86-smp-user-fair.md) | 128 | HIA selects two weighted kernel jobs per CPU after user work. |
| [Weighted](x86-smp-user-weighted.md) | 254 | AP timer callbacks choose between two user tasks. |
| [Timed](x86-smp-user-timed.md) | 265 | A waits until its seventh local timer delivery. |
| [Migrate](x86-smp-user-migrate.md) | 265 | Suspended kernel jobs switch CPUs. |
| [Peer](x86-smp-user-peer.md) | 265 | The two B tasks swap APs and return. |
| [Service](x86-smp-user-service.md) | 246 | B jobs keep their own weights and service during migration. |
| [Blocked](x86-smp-user-blocked.md) | 246 | Actual ready-table states back the timer delay. |
| [Remote wake](x86-smp-user-remote-wake.md) | 246 | Each AP wakes the other AP's A task. |

## What must match

- All 48 initial weighted kernel schedules must match, including
  both final task stacks' saved pointers and waiting ages per CPU.
- The 30 later kernel migration records must match across the
  five images containing that phase.
- The timed and migrate AP histories must match. Peer adds exactly
  two handoff receipts per AP. The earlier deadline delay and the
  later per-identity service accounting must each change the
  corresponding timer history.
- Compared with service, blocked adds exactly seven ready words per
  AP. Remote wake adds exactly the source and destination addresses
  per AP. Every other history byte must stay unchanged.

The test perturbs five records covering both kernel schedules and
three AP history extensions. Each altered observation must be rejected.
It intentionally excludes variable user counters, interrupt arrival
order and kernel roster contention from cross-boot byte equality.
The per-profile replay checks those values against each boot's own
hardware trace. These are bounded QEMU fixtures. General scheduling,
arbitrary process migration and default Linux boot acceptance remain open.
