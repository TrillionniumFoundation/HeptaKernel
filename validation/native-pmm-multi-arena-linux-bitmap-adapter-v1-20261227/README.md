# Native multi-arena Linux bitmap PMM adapter v1 evidence

The accepted r3 execution ran **2,658 actual native adapter calls**.
Independent saved replay reconstructs the entire fixed catalog, and all sixteen
refusal controls pass. This directory records zero guest executions and leaves
full Linux acceptance **HOLD**.

See `docs/native-pmm-multi-arena-linux-bitmap-adapter-v1-20261227.md` for the ABI,
legacy error precedence, preserved reserved bytes, full-buffer observations,
stack analysis and fresh-run commands.

## Retained files

- `execution-report.json` and `build-report.json`: exact accepted reports.
- `saved-replay.json`: independent replay of all 2,658 calls with zero new calls.
- `replay-controls.json`: sixteen actual evidence refusal checks.
- `raw-evidence.tar.xz`: every accepted native build/execution file, complete
  compressed mapping trace and journal, refusal fixture, all bound source inputs,
  qualified compiler binaries/reports/candidate sources, recorded native tools,
  independent replay, documentation and the packaging script.
- `archive-manifest.json` and `archive-verification.json`: exact archive member
  names, modes, lengths and SHA-256 values, checked against every original byte.

The archive contains 248 regular files and 28,529,108
uncompressed bytes. Its compressed size is 4,843,708 bytes.
SHA-256: `3bd1f8eacd821be5af3ed9eee285f60f35ca11225b5fe281110857d4a86dd010`.

Archive entries are relative under `original/`; reports preserve their original
absolute paths. Inspect in a separate directory. Exact saved replay requires
those paths and tool identities in an isolated environment. Fresh reproduction
uses new output directories. Packaging adds zero subject compiles, calls or guest
boots. Failed prior attempts are separate and receive no accepted-call credit.
