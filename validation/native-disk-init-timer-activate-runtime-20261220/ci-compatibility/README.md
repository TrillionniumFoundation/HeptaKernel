# Runtime99 R3 targeted CI compatibility evidence

This directory records the completed targeted compatibility run against the fresh runtime99 R3 build. The process finished successfully with exit code 0. Its complete execution report is retained as an XZ-compressed JSON file, with a verified decompression round trip.

## Recorded inputs and results

- Runtime report: 36,350,828 bytes; SHA256 `887ba8a681371ecedaee2db54d3c85fa1a47dbb69a3f6815ba48b9c742611e0c`.
- The run reread 529 runtime source inputs, all 99 native objects, and both ELF images before and after its checks.
- Twelve current workflows were covered: nine inline runtime assertion prefixes and three wrappers around the shared qualifier.
- All 23 previous runtime98 count guards rejected the real runtime99 report, and all 23 updated count guards passed.
- The inline prefixes executed 204 assertion statements with 3,487 evaluations. The shared runtime prefix executed 64 assertion statements with 215 evaluations.
- Complete import and device component checks, the released timercall qualification, 13 current compiler profiles, 12 historical compiler profiles, and the authenticated 99 → 98 → 97 → 96 predecessor chain were checked.
- Eighteen campaign fields and eleven CI receipt fields were checked as numerical contract projections. Those projections do not constitute executions of those campaigns or receipts.

The ELF64 image SHA256 is `9dae27c9b13d4990420d537c58be19538e13f34f9bb00aa7089567acde786930`; the ELF32 image SHA256 is `8a75986ea57de279f63149ea904ef02f11985b4c17217a544286a9e76c7ccd10`.

## Read the complete report

With Python's standard library, from this directory:

```sh
python3 -c 'import lzma,pathlib; p=pathlib.Path("targeted-execution-report.json.xz"); pathlib.Path("targeted-execution-report.json").write_bytes(lzma.decompress(p.read_bytes()))'
```

The decompressed JSON must be 197,576 bytes with SHA256 `799f1ad5d0bb5a2945b121493a7a6bc25f52ba313bd0759ba3c7640e6c753b3e`. The compressed file is 15,768 bytes with SHA256 `8ea8b8f8403c39bb452d7e3f8d1719cc5af36fb5b8037be875bf7f4d3416e91d`.

## Evidence scope

`summary.json` records the observed counts and input identities. `execution-status.json` is the authoritative terminal process status, and `stdout.log` is its captured output. `pre-execution-source-map.json` preserves the immutable source-map snapshot from before the run; pending-state fields in that snapshot are historical, not the final execution outcome. `delivery-manifest.json` identifies the six evidence files as prepared before publication.

`validate_targeted.py` preserves the exact executed driver, including the original absolute checkout and report paths. Reproduction requires restoring that matching input closure and toolchain environment; this file alone is not a portable full-CI runner.

This run did not execute complete GitHub workflows, the full CI matrix, compiler builds, binding campaigns, or guest boots. It did not execute the shared qualifier's Git-cleanliness/source-commit gates or final CI receipt emission. Separate runtime build and guest qualification evidence is recorded in the parent delivery directory. Full Linux acceptance remains HOLD.
