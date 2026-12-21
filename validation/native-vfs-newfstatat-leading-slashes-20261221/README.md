# Bounded newfstatat leading-slash normalization

Date: 2026-12-21.

The HIA component at `71cfc7941148670484f485d0b7373caf8d4b4065` normalizes
repeated leading slashes in already-captured bounded paths. Only
`nfat_path_resolve` changes; the other 25 component functions are byte-identical.
The original 64-byte capture bound and flag/error ordering remain in force.
Absolute paths ignore `dirfd`; slash-only, internal-slash and trailing-slash
paths retain the component's explicit unsupported result.

## Actual native execution

| Observation | Result |
| --- | ---: |
| Native ordinary-function calls | 10,864 |
| Successful publications | 5,868 |
| Refusals preserving every input root | 4,996 |
| Complete root bytes compared | 144,942,306 |
| Canary bytes compared | 2,085,888 |
| Published stat-structure bytes compared | 844,992 |

The source is compiled twice and the actual object, linked shared-library text
and loaded executable text are bound to the same bytes. A priori fixtures are
checked before native loading. Replaying 10,864 saved trace rows adds **zero**
new native calls. The process finished with exit code 0 and complete, durable
logs; the report and artifact identities are retained in
[checkpoint.json](checkpoint.json).

## Integration boundary

The embedded frame bridge now contains the changed helper; its other 71
functions are byte-identical. Frame and usercopy provider identities bind the
current component, while the 170,186-byte usercopy HIA program is unchanged.
Four deterministic author checks and 302 offline tests in ten suites pass,
including 20 leading-slash binding controls and 117 traversal/accounting tests.
The guest expectations are updated within the existing 47-capture capacity;
their planned totals are not actual execution evidence.

This component campaign uses caller-owned arrays: it has no guest boots,
actual user-copy transport, privileged execution or full Linux acceptance
credit. The existing frozen runtime101 image predates this change; its results
cannot qualify a new source snapshot. Fresh source-bound integration and
actual guest execution are required before this boundary can be marked passed.
