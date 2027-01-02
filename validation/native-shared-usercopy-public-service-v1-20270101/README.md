# Public shared-v2 user-copy service qualification

This retained revision qualifies the HIA public symbol
`native_disk_init_usercopy_plan` with the shared-v2 planner body and its exact
combined ownership provider. The implementation and integration requirements
are in [the service contract](../../docs/native-disk-init-shared-usercopy-plan-service-v1.md).

| Observation | Retained result |
| --- | --- |
| Correct public-service native calls | 1,595 |
| Complete-root contract corpus | 1,569 calls |
| Calls retaining the same three backing allocations | 11 |
| Guard-page and wholly inaccessible-pointer calls | 15 |
| Separately compiled incorrect HIA modules detected | 3 |
| Saved observation corruptions rejected | 10 |
| Forged build scope/protocol declarations rejected | 8 |
| Ordinary native prelink graph | 2 objects, 3 ABI records, 1 external call |
| Planner stack requirement under unchanged policy | 65,104 / 65,536 bytes |
| Matching physical-transfer standalone stack requirement | 37,504 / 65,536 bytes |
| Actual physical transfer calls and guest executions | 0 |

The public planner source changes only the exported name in the original
shared-v2 provider. Its emitted native text is identical to that provider.
The correct object and three intentionally incorrect objects were each compiled
twice, producing eight actual compiler invocations for this revision. The host
campaign loads only their admitted ordinary two-object libraries. The matching
privileged transfer appears in a separately sealed three-object analysis ELF;
that ELF is not loaded or executed by the host campaign.

The native calls compare complete input/output roots with an independent
interval and ownership oracle. The retained history preserves actual backing
addresses and previous plan bytes while recording caller-supplied owner and
request changes. Protected cases include six exact-end guard-page calls with
readonly input pages and nine pre-load shape refusals with all pointers in
inaccessible mappings. The three incorrect implementations expose suppressed
owner failure, truncated `u64` errors and the old anonymous epoch.

The first successful campaign was repeated after independent review required
stricter saved scope checks. This publication binds the second fresh build and
execution. It does not add the earlier campaign's calls to the counts above.
The current reader rejects false runtime/whole-Linux completion, incompatible
plan magic/version/epoch offsets, and treating a privileged object as ordinary.

## Retained files

- `report.json` records the observed counts and archive readback.
- `saved-validation.json` records all 18 rejected saved-data controls.
- `manifest.json` records every original absolute origin, byte length, SHA-256
  and POSIX mode for 3,360 retained files.
- `native-evidence.tar.xz` contains 65,643,462 uncompressed bytes of original
  source snapshots, compiler inputs/outputs, qualified compiler binaries,
  native objects, libraries, semantic traces, complete root payloads, guarded
  child receipts and original build/qualification reports.

The archive is 5,048,076 bytes with SHA-256
`2b69c9c04aa121bb2f2fa251a161da7d2be0e706d2dd0b75cf3a2a1325d7398c`.
Every archive member's bytes and mode were reread and matched to the manifest.
Archive member paths are relative beneath `roots/`; packaging did not install
anything at the recorded original locations. The original semantic readers
and their successful replay receipt are retained without rewriting their input
paths. The existing archive reader can repeat the byte/mode check directly:

```sh
python3 -I -S -B tools/package_task_pair_image_apply_v1.py \
  --verify-archive validation/native-shared-usercopy-public-service-v1-20270101/native-evidence.tar.xz \
  --manifest validation/native-shared-usercopy-public-service-v1-20270101/manifest.json
```

The full runtime must still bind the prepared VM frame, shared configuration,
cold caller, common physical owner allocation, actual transfer and complete
outer stack. This component qualification does not change the default runtime
or whole-Linux acceptance, which remains **HOLD**.
