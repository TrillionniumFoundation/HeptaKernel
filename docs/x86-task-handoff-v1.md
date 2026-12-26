# Serialized handoff between fixed x86 CPU pairs

The [HIA handoff module](../src/x86_task_handoff_v1.hepta) coordinates
one task per pair for CPUs 0 and 1, and CPUs 2 and 3. Task ID 1 refers
to a different stack in each pair. The caller supplies a live,
zero-initialized, eight-byte-aligned 36,864-byte arena and separate
mapped stacks. Both CPUs of a pair share one ready set and stack table.
All changes to either table must take place inside the turn defined below.

## API

Each operation takes four unsigned 64-bit values `arena, length, cpu, turn`
first. The CPU must be in 0 through 3. A zero-based turn belongs to the
matching CPU parity. Turn numbers must stay below 2³⁹ minus 3. Additional
arguments and results are also unsigned 64-bit values. Zero indicates
refusal or timeout.

| Export | Remaining arguments | Successful result |
| --- | --- | --- |
| f0 | None | Acquired phase, 8 × turn + 1 |
| f1 | Ticket and selected SP | Authorized SP |
| f2 | Ticket and suspended SP, or zero to retire | Published phase, 8 × (turn + 1), plus 4 on retirement |

The two pair pages start at arena offsets 4,096 and 8,192. The byte
offsets below are relative to the start of each page.

| Offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 8 | Turn and phase |
| 8 | 8 | Authorized SP for the next entry, zero after retirement |
| 64 | 512 | Ready set, using slot 1 |
| 576 | 2,560 | Stack metadata and CPU peaks |

1. Acquire the turn with `f0`. The low three phase bits advance from 0
   to 1 with a locked compare and exchange. A sibling can wait for one
   preceding turn, with a budget of 16,777,216 attempts. An expired wait
   does not transfer ownership.
2. Under the turn, initialize or claim the ready entry and use
   [the selector](x86-task-stack-selector-v1.md). Pass the ticket and
   selected SP to `f1`. Admission checks the ready word, CPU, generation,
   table SP and independently published SP. The first entry requires the
   stack top minus 64. Success consumes phase 1 exactly once, advancing to
   2. The caller may use only the returned SP for the cooperative switch.
3. After the task yields back to the controller, record its
   [suspended frame](x86-task-stack-update-v1.md) and release the ready
   ticket. For retirement skip the update and retire the ready entry.
   The pair turn still excludes the sibling from both tables.
4. Call `f2` off the task stack. It checks the free or retired ready word,
   generation and recorded SP. The low phase bits advance from 2 to 3,
   excluding other publishers. It publishes the new SP, then advances
   to the next turn's phase 0. Retirement clears the published SP and
   closes the next turn with phase 4. A new acquisition cannot match it.

Locked x86 operations order publication and acquisition. The guard
assumes one controller per CPU and no external writers. The selected
SP must already have passed the selector's geometry checks. A failed
update or publication must stop dispatch. Unexpected corruption during
publication can leave phase 3 held. There is no takeover or recovery
protocol. The final task stack stays allocated.

## Native metadata validation

~~~sh
python3 -IB tests/test_x86_task_handoff.py --compiler "$K"
~~~

The [test](../tests/test_x86_task_handoff.py) links the native HIA
guard, ready set, selector and updater. It drives 64 turns per pair
under a serial host model and retires both tasks. It checks the whole
arena before and after each of 2,214 refusals. These include bad geometry,
wrong owners, duplicate acquisition or entry, early publication, stale
generations, wrong release arguments and post-retirement attempts.
One control substitutes an aligned in-bounds stale SP in the metadata.
The selector observes the changed row, and the guard rejects the
discrepancy against the independent publication. This host test uses
numeric stack bounds and does not execute a switch.
