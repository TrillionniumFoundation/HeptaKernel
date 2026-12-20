# Import-start host qualification: source checkpoint

This checkpoint adds a guarded host campaign, an independent finite Python
model, and controlled C providers for the compact import-start component.
Its base source is `abb9aba42939795edef1c40ddd8d0313c665e1d6`, tree
`04f4bcfab99211da630dbd4eb64d726454035c21`. The source-only check authenticated
all 186 native inputs and all 192 host inputs. The three new host files were
unpublished at the time of that check; their complete bytes and Git blob
identities are recorded in `source-preflight.json` and published here.

**No native subject calls or guest boots have run for this host checkpoint.**
The original released compact producer has a separate qualification. The
consumer native gate, actual host campaign, production binding, and whole
runtime stack obligations remain separate acceptance boundaries.

## Planned campaign

The original-provider campaign uses three independently authored 4 MiB ext2
images: 1024-byte blocks with revision 0/128-byte inodes, and 2048/4096-byte
blocks with revision 1/256-byte inodes. It enumerates 809 cases per geometry:
40 phase/counter boundaries, 64 carries, 496 preserved-byte checks, 24 random
counters, 24 invalid full-width shapes, 34 busy-state/error-order cases,
123 request cases, and four disk refusals. Eight calls per geometry reuse the
actual mutable roots. That gives 2,451 original ordinary component calls.

A separate controlled library retains the complete admitted caller text and
ABI while explicitly replacing both providers with C fixtures. Its 100
full-u64 status pairs and 24 invalid shapes produce 124 component attempts.
The trace observes every provider argument and call count, request offset
512/length 107, exact full-width return, and mutations at runtime byte 511
and state byte 9023. Forty cases give preparation a nonzero high word with
low word zero or sixteen. These controlled providers are never credited as
original providers or as an admitted original three-object graph.

A forked original-image campaign checks 24 shape refusals using three
PROT_NONE mappings. A separate valid-shape control must fault, proving that
the original image reaches content access. It is counted as an attempted
entry and an expected fault, not an ordinary return. The complete plan is
**2,600 attempts, 2,599 returns, and one expected fault**.

Every ordinary call checks the complete 4 MiB immutable disk, complete
619-byte control and 9,024-byte state, 32-byte canaries at each allocation
boundary, pairwise disjoint complete allocations, and loaded text before and
after entry. Full disk observations are retained as content-addressed assets;
complete guarded mutable roots are retained in the trace. The request copy
must remain unchanged through both calls. Four-phase journals retain actual
prepared/attempted/returned/verified observations and counters.

The saved replay authenticates every recorded artifact, source and native
receipt, replays every complete-root expectation and reused-root history,
and validates the exact plan and journals without loading or calling a native
library. Fixture replay binds original manifests, complete image bytes,
producer binaries, command outputs, freshly authored timestamps, independently
reparsed debugfs metadata and every expected payload. It adds zero native
calls and zero guest boots. Original provider invocation counts are not
independently observed and are not assigned additional native credit.

## Interfaces and source checks

After the native gate succeeds, the host CLI is:

    python3 -I -S -B tests/test_disk_init_import_start.py       --native-report NATIVE/report.json --output HOST
    python3 -I -S -B tests/test_disk_init_import_start.py --verify-only HOST/report.json

The native report must pass its unchanged complete three-export stack gate
at 65,536 bytes before the host loads any subject. Existing provider objects,
ABI, text, native admission, and released compiler verification stay mandatory.
This checkpoint contains no production assembly or runtime builder changes.
The C fixture passed GCC syntax-only checking; it emitted no object code.

Run `python3 -I -S -B validation/import-start-host-source-20261219/verify_source.py`
in the candidate checkout to verify the complete 192-input source inventory
and included checkpoint identities. Full Linux acceptance remains **HOLD**.
