# First CCITT/ITU original-C reference evidence

The successful original run is [52864220724](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52864220724), job 163653188385, attempt 1, at `7ad63ecbec9696e202486a172730a24e2458b36c`.

The immutable capsule contains 176 files / 1,630,608 logical bytes. Its 2,217,774 raw serialized bytes have SHA256 `1838bbd9a170669659a680502d5f625893cb219720adaa1de92cf83eabab0a89`. The full CI log retains all 722 ordered parts, including a GitHub transport BOM at part 491.

Actual result: 66 frozen inputs / 530,289 bytes; 17 provenance tests passed; two original C compilations and seven driver processes; one internal build file verification and one independent file verification. Both libraries are 13,840 bytes and byte-identical. Original-C/HIA target calls, HIA compilers, source VM calls, target-library loads and guests were all zero in this campaign.

`read-capsule-r5.js` is the final independently reviewed reader. `expected-capsule-context.json` binds the exact branch commit, run, orchestration, inputs, translation unit, compiler flags and original table bytes. Reader history retains all earlier readers and their scope. R3's first transport-prefix refusal, R4's same-log pass and R5's same-log pass are retained separately. No test or compiler campaign was rerun to repair a reader.

`ci-preparation-history.json` preserves all four unexecuted/final controller drafts, both workflow drafts and the unchanged input manifest as complete text. Its preparation-only counters do not replace the actual successful campaign counters in `ci-observation.json` and the capsule.

The system Python/GCC/helper binaries are external runner tools whose identities are recorded. All source inputs, compiler output libraries, dependency files, streams and reports are embedded. The Actions ZIP digest is an API observation; this publication verifies the capsule and its members directly.

See `docs/native-linux-crc-ccitt-itu-v1.md` for the source semantics, true C ABI and remaining HIA native qualification.
