# Original user-paging and user-context cohorts on runtime102

This adapter runs both complete original ordinary-host mains and binds their
unchanged eight-object boot graph to both ELF forms of the actual
fault-controls runtime102 image. It independently replays every saved ordinary
root observation through the original models and ordered catalogs.
Receipts are in `validation/runtime102-user-boot-20261227/`.

## Actual execution

| Original cohort | Saved ordinary calls | Protected child calls | Compiled mutation calls | Total actual native calls |
| --- | ---: | ---: | ---: | ---: |
| User paging | 3,596 | 0 | 0 | 3,596 |
| User context | 1,257 | 7 | 6 | 1,270 |
| Total | 4,853 | 7 | 6 | 4,866 |

Paging has 108 accepted and 3,488 refused ordinary calls. Context has 298
accepted and 959 refused ordinary calls. The two traces retain 90,093,219
bytes of complete root postimages: 89,641,088 paging bytes and 452,131
context bytes. The other 13 calls have separately scoped saved evidence.

Six context mutations each compile twice and link once: **12 HIA compiler
executions, six ordinary linker executions, zero guest executions**.
The original producer durable job is `1a2b751c16e-d253-3d62c`.

Each main runs through its unchanged original `frozen-open` wrapper. Each
wrapper admits and rereads the original complete runtime101. The outer
adapter separately verifies actual runtime102. Original reports are never
reshaped into a different object count. Original Make recipes and argument
roles are checked, but Make itself is not invoked.

## Source and object attribution

| Pinned original main | SHA256 |
| --- | --- |
| `tests/test_disk_init_user_paging.py` | `d86c518fa5f6ebf942a1aeaa6e11ef925b9076fcc62c461ec90f5f7d8cb81eac` |
| `tests/test_disk_init_user_context.py` | `fa2d5c62818a5c7d746c893da3527a8daf8f1199dfb1ea7d2bb52a00a85062bc` |

The complete eight-object boot graph and retained host library are admitted.
Every complete object must match an unambiguous member of both verified
runtime102 image bindings; paging and context owners each occur once.
Mutation objects remain ordinary-host controls.

The original wrapper, observers, models, transitive Python dependencies,
source/ABI inputs, real runtime verifiers, compiler and linker identities,
and input snapshots are bound. Four frozen executing source identities are
listed in `source-manifest.json`.

## Saved observation boundaries

The reader extracts all pinned original top-level functions except `main`
and each complete writing trace loop. AST checks preserve the entire call
observer and ordered catalog. Generated functions and derivation contracts
are retained.

A fresh module supplies saved byte arrays through a pure transport. Original
models and assertions judge them; each reconstructed JSON record must match
the entire saved record with exact scalar types. Missing, extra, repeated,
reordered, relabeled or corrupted records are refused. Original module
globals and verifier functions are unchanged; saved addresses are never
dereferenced.

The full paging catalog retains all 3,072 table-slot controls, 32 claim-word
controls, 15 duplicate-page pairs, exact 17 published entry words,
noncontiguous pages and original observer controls.

| Boundary | Independent saved readback |
| --- | --- |
| Ordinary before/after payloads | All bytes, lengths, statuses, hashes and catalog order |
| Allocation geometry | Sorted, disjoint recorded ranges and exact extents |
| Native argument address order | Not uniquely saved for equal-size allocations |
| Prefix/suffix canaries | Original live checks preserved; no saved canary bytes |
| Seven protected children | Original catalog, parent predictions and successful exit records |
| Protected-child raw postimages | Not saved; no new raw-memory or guard-page observation |
| Six compiled mutations | Exact source edits, compiler identities, repeated objects, linked text/ABI and independently reconstructed result hashes |
| Compiled-control raw postimages | Not saved; no raw-postimage replay claim |

The six mutations are `wrong-user-cs`, `skip-startup-binding`,
`wrong-irq-callback`, `old-frame-offset`,
`skip-irq-context-disjointness` and `skip-irq-state-extent`.
Fourteen synthetic reader controls passed locally and on the retained host;
these controls add no native credit.

## Independent replay and complete remote archive

A fresh process completed saved readback in 190.361 seconds: 4,853 records,
two complete catalogs, seven protected-child records and six control hashes.
It added zero native, compiler, linker or guest calls.
Replay/archive job: `1a2b764d2ce-d253-3d80e`.

- Archive: `/home/qq/hka51f-user-boot-evidence-r1/user-boot-producer-r1.tar.xz`
- Size: 3,293,912 bytes
- SHA256: `323f718e0dcb621c6f75ce315d2cf538c6b944552f423058217fa65dd8c121df`
- Members: 743 regular files; 54,876,927 total member bytes including manifest

The packager reopened the archive and checked every member's bytes, size
and mode. It retains complete original outputs and traces, input snapshots,
compiler/linker outputs, generated oracles/contracts, execution/replay logs,
executing sources, selected retained objects/library, and both runtime
images and build reports. Full external compiler/baseline trees remain
external; portable standalone execution is not claimed.

The complete archive is now published as
[`user-boot-producer-r1.tar.xz`](../validation/runtime102-user-boot-20261227/raw/user-boot-producer-r1.tar.xz).
The exact remote compact receipt is retained as `remote-compact.json`.
The original source-publication `report.json` remains unchanged; its earlier
pending marker is superseded by `archive-transfer.json`, `archive-verification.json`
and the independent `root-archive-verification.json`. Root streamed all 743
members, checked their bytes, sizes and modes, and compared all four executed
source files exactly. External dependencies retain their documented scope.

## Reproduction and remaining scope

Run `python3 -B tests/test_disk_init_fault_controls_user_boot.py` for the
reader controls. On the retained host, use an owned TMPDIR outside protected
source/build roots:

```sh
TMPDIR=/home/qq/owned-user-boot-temp python3 -I -S -B tests/test_host_disk_init_fault_controls_user_boot.py --runtime-report /absolute/runtime102/report.json --output /absolute/new-user-boot-output
TMPDIR=/home/qq/owned-user-boot-replay-temp python3 -I -S -B tests/test_host_disk_init_fault_controls_user_boot.py --verify-report /absolute/new-user-boot-output/report.json
```

Historical baseline/candidate trees, objects/libraries, compilers and verifier
dependencies must remain at their recorded paths. Missing or changed inputs
cause refusal.

Whole-runtime and consumer-matrix qualification, default-profile promotion,
physical provenance, hardware TLB behavior, SMP, general memory management
and physical reclamation remain false. No physical page contents are
accessed. `full_linux_acceptance` remains `HOLD`. The result binds runtime102
and does not automatically qualify later runtime103 or runtime104.
