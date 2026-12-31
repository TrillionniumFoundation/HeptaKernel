# CAS32 qualifier source and data-check checkpoint

Status: **SOURCE_DATA_PASS_NATIVE_PENDING**.

This checkpoint adds the separate qualifier, a standalone Make entry, the static caller contract and its pure-data controls. The original kernel lock and default build entry are unchanged. The source authoring capacity repair and its completed attempt 05 archive remain in the separate author-only publication.

The final qualifier is Git blob `e1e8695cfa900ef37bf655a999f6bba773018602`, 71,211 bytes, SHA-256 `21df56b399a7dc7ff3d66c3cf49ef1932b3fe460973570545d851746e683bc7d`. The new data checks produced three synthetic helper acceptances, 18 helper/admission rejections, and four author/qualifier `-O`/`-OO` refusals before requested output creation. The test driver returned 0 with empty stderr. The retained report distinguishes these synthetic data checks from native execution.

## Contents and raw evidence

`source-data-checks.tar.xz` contains 43 regular files and 367,616 uncompressed bytes. It includes the complete six-file provider source input set, the test driver and recording script, static contract and documentation, the raw test report, original outer argv/stdout/stderr/exit record, all four optimization guard records, and the synthetic input data that was saved by the test. The fixed test driver defines the in-memory negative fixtures exactly. It also contains the pinned upstream export-emitter reference used to verify that the real HIA `f0` symbol carries a positive wrapper length.

Compressed archive identity:

- Bytes: `62776`
- SHA-256: `ab9e78293c007b3d03fb12252116679a15c22f8fc268cfa0521332528cdcda06`
- Git blob SHA-1: `2a0f763b6cf074d9129f271ccc0ea23ba6192396`

`archive-index.json` records every member's exact bytes, SHA-256, Git blob SHA-1 and mode. `archive-readback.json` records the successful full member-by-member comparison with the original local files. Tar owner names/IDs and modification times are normalized; original file contents and permission modes are preserved. Raw JSON reports were uploaded as their original bytes.

After checking the archive identity against `publication-manifest.json`, it may be extracted into a new empty directory with `tar -xJf source-data-checks.tar.xz -C NEW_EMPTY_DIRECTORY`. This is source and data evidence, not an executable qualified provider capsule.

## Scope and remaining gate

New HIA compiler invocations: **0**. New C compilations: **0**. New CAS32 subject invocations: **0**. Guest executions: **0**. The test driver launched exactly four Python children for optimization refusal checks. The source checkpoint does not grant native qualification.

The next gate is the already specified independent CI run: original qualified kernel seed, C1/C2/C3 and three equal raw images, 42 recorded HIA compiler processes, exact opcode/oracle/refusal checks, correct native observer and the two faulty machine controls, then pure provider admission. Atomic32's original-Linux-C component comparison is separately gated on that provider.

The earlier frontend v1 raw directory was lost with an executor reset. This new run is separately recorded; it is not a reconstruction or a relabeling of the missing original evidence. Full Linux acceptance remains `HOLD`.
