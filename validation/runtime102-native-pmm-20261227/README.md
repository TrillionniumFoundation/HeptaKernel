# Runtime102 original native PMM and user-memory-claim evidence

Producer and fresh-process saved replay both passed on ai395. The unchanged
original mains performed **889 native calls**: 440 PMM calls and 449
user-memory-claim calls. The independent reader replayed all 889 retained
records, both complete original catalogs and both original lifetime catalogs.
The producer performed no HIA compilation, ordinary linking or guest boot.

`report.json` is the compact publication receipt. The complete producer report,
original main reports, wrapper selections, source snapshots, roots, traces,
generated replay functions, logs and native objects/libraries are inside the
raw archive. `producer-process.json` and `replay-archive-process.json` retain
the durable process receipts and terminal exit status; the adjacent stdout and
stderr files retain the exact tool-observed streams.

## Archive

| Field | Value |
| --- | --- |
| File | `raw/native-pmm-producer-r1.tar.xz` |
| Bytes | 2,645,484 |
| SHA256 | `439620b04c81b45b439e7688b0b274d8b4181f6503c4e0460a90b806b2ffb560` |
| Regular members | 826 |
| Original member bytes | 43,345,504 |
| Added manifest bytes | 247,193 |
| All archive member bytes | 43,592,697 |
| Original producer report SHA256 | `b10ac9a120bcaa0ae64a06ce43b8983187fb539eca37720a282ca2113bc02ee1` |

Every member's exact bytes, size and mode were checked remotely and again
locally. The four executing source files also match the publication checkout.
Six retained native files are included: the four distinct owners and the two
linked component libraries. Candidate and baseline images and build reports
are retained under `retained-runtime/`. The full external compiler and
historical dependency trees remain external and are required by complete
candidate readback; no original receipt is relocated or rewritten.

## Execution receipts

The producer job is `1a2b726ee10-d253-3d12a`; its actual main phase took
713.068335325 seconds. The independent replay/archive job is
`1a2b72d553f-d253-3d201`; its reader phase took 176.52447203699558 seconds. Both
terminal records report exit code 0, complete durable output, no timeout and no
automatic retry. This batch has one producer attempt. The 13 synthetic source
controls also passed; their original host log is `source-controls.log`.

The retained source is `/home/qq/hka51f-native-pmm-source-r1`, the producer output
is `/home/qq/hka51f-native-pmm-run-r1`, and the separate saved reader output is
`/home/qq/hka51f-native-pmm-replay-r1`. Both producer and reader use owned
temporary directories under `/home/qq`.

## Observation limits

The original live native runs retain their guard checks. No guard bytes were
saved, so the reader grants zero saved-canary credit. Neither original stream
records allocator-request postimages; the PMM stream also omits each lifetime
call's boot/work postimages. The claim stream does retain each lifetime call's
pool and claim-work bytes. PMM's 27,496 partial-work comparison bytes and
58,520 excluded scratch bytes retain their original scope.

Whole-runtime qualification, default promotion, general memory management,
physical reclamation and SMP/concurrent allocation remain false.
`full_linux_acceptance` remains `HOLD`. No runtime103 or runtime104 execution
credit is transferred from this runtime102 cohort.

See `docs/disk-init-fault-controls-native-pmm.md` for the exact source pins,
object-binding method, replay boundary and reproduction commands.
