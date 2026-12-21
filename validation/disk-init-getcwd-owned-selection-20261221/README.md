# Owned-getcwd read-only input selection

The selector preserves all 64 retained VM-runtime objects and selects 13 additional objects: 11 ordinary providers after ten exact shared-object matches, the owned-getcwd candidate and the checked renamed copy transfer. The resulting contract has 77 selected objects, 19 direct imports and 37 candidate external call sites. It does not replace the default 101-object graph.

## Observed offline replay

The main-thread replay retained here passes 178 tests: 23 owned-source, 34 native-build/readback contracts, 18 newfstatat oracle-binding, 42 provider-binding and 61 selection tests. Every pre-existing recorded input remains unchanged during this replay. `report.json` records the exact source hashes, commands, counts, durations and complete stdout/stderr identities. This is an explicit recovered source snapshot, not a claim that every unrelated file in a later concurrent main commit was tested.

The 61 selection tests use synthetic ELF fixtures and explicitly mocked compiler provenance, with real object parsers and sealed snapshot selection. Successful fixtures do not qualify a real 77-object runtime. The exact candidate identity check rejects those fixtures when not mocked. Boolean/integer substitution, stale newfstatat bindings, path/export collisions, missing inputs, input mutation and altered saved reports are rejected.

## Reproduction

Run the five test scripts listed in `report.json` from the repository root using `python3 -I -S -B`. The dedicated `getcwd-owned-frame-contract.yml` workflow also checks deterministic candidate authoring and the selection CLI help. Use the CLI commands in `docs/disk-init-getcwd-owned-frame.md` only with complete original build reports.

## Acceptance boundary

This replay performs zero native compiler, candidate, privileged or guest executions. The selection operation remains read-only and does not prelink, link, load or run an image. Mixed-profile gate, linked-image, runtime, guest, physical ownership and default-integration claims remain false. Full Linux acceptance remains **HOLD**. The real current-provider construction is a separate operation and must retain its own compiler and object evidence.
