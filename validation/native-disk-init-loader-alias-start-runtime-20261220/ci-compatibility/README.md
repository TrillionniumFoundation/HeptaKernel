# Runtime100 CI compatibility evidence

The targeted runtime100 check and the twelve Make dry runs completed with exit
code 0. This package retains their actual reports, terminal process status,
executed drivers and source identities.

## Actual runtime checks

The targeted run read the fresh runtime100 report (37,415,180 bytes, SHA256
`ab477c1b1d1f20b24479286dd5e4f68f5c7b806acc4522def49909a323602e15`),
both complete ELF images, all 100 native objects and all 538 runtime source
inputs before and after the checks.

- All 23 prior runtime99 count guards rejected the runtime100 report; all 23
  updated guards passed.
- Nine inline runtime prefixes executed 204 assertion statements with 3,541
  evaluations. The shared runtime prefix executed 67 statements with 218
  evaluations.
- The authenticated predecessor chain was 100 → 99 → 98 → 97 → 96. Complete
  loader, import and device component checks were executed, together with
  the released timercall qualification and the 13 current / 12 historical
  compiler-profile branches.
- The bootcall inventory was independently bound to 100 objects. The unchanged
  timercall inventory remained bound to its original 99-object prefix. The
  added closed object's inventory-extension evidence was recomputed.
- Eighteen campaign fields and eleven CI receipt fields were checked as
  numerical contract projections; their campaigns and receipts were not
  executed by this targeted run.

The ELF64 SHA256 is
`0d69a66df716a780df0b4362b45e9df201df1d4789a23993313fd8c74d6dd846`;
the ELF32 SHA256 is
`71582f189c6271f9678405cfe10afae703f16f1d28150477e2cf93437a2f39d8`.

## Static and Make checks

`static-review.json` records source-shape and shell-syntax checks.
`make-dryruns.json` retains all twelve actual `make -n disk-init-runtime`
commands and their successful outcomes, including the matched bootcall and
timercall toolchain directories. These dry runs added no compiler invocation,
runtime build or guest boot.

`pre-execution-source-map.json` preserves the source-map snapshot from before
execution. Its pending-execution fields identify that earlier state; the
terminal reports in this directory record the completed outcomes.
The runtime99 source baseline is commit
`0317e44eae8d1325b16c9bc3645fc8b75d0cd36d`.

## Complete targeted report

From this directory, decompress the complete JSON with Python's standard
library:

```sh
python3 -c 'import lzma,pathlib; p=pathlib.Path("targeted-execution-report.json.xz"); pathlib.Path("targeted-execution-report.json").write_bytes(lzma.decompress(p.read_bytes()))'
```

The compressed file is 16,296 bytes with SHA256
`0f66ab5518cbcf68375c25e8df6bb186823b45139e42c53f0d4c0a58ae5d2d63`.
The decompressed JSON is 204,831 bytes with SHA256
`ad885a5034276649f94dfcbf2e0a38394b191c3a9f846232b06e614d2d8b6829`.
The decompression round trip was checked before publication.

`validate_targeted.py` and `validate_make.py` preserve the executed source,
including original absolute checkout and stage paths. Reproduction needs the
matching runtime/toolchain closure and the runtime99 comparison files in the
recorded `before-ci100` directory; those baseline file bytes are published in
the source commit above. These retained drivers are not a portable full-CI
runner by themselves.

## Qualification boundary

This package adds no native build or guest execution credit. It does not
execute complete GitHub workflows, the full runtime matrix, binding campaigns,
the shared qualifier's Git-cleanliness/source-commit gates, or final CI receipt
emission. The parent delivery directory retains the separate native build and
guest qualification. Full Linux acceptance remains HOLD.

`delivery-manifest.json` identifies the ten prepared evidence files. It is the
immutable prepublication preparation record; this README supplies their scope.
