# CCITT / ITU-T first source qualification

Actual status: SOURCE_ONLY_PASS. The first author and source VM campaign ran at commit `8850893fec57feaaeb27ea5b08672eb49c2de528`, GitHub run `52854919687`, job `163621612292`, attempt 1. Both child processes completed once with exit 0 and empty stderr.

The source VM observed 8,842 bulk calls, 9,570 byte calls, 168 extent refusals, 112 empty calls and 104,284 bytes loaded. The 12 input files remained unchanged. Stores and internal calls were zero. C/HIA compiler, native-HIA, original-C and guest calls in this campaign were zero.

`evidence-capsule.json` is the exact 160,028-byte payload recovered from the original 53-part CI log. SHA256: `80cae597f52279eda40c5f2406d2918fd1fb8038de99ae7a66e08eae242a9dcf`. It contains 21 files / 116,208 logical bytes, with complete bytes, modes and identities. `ci-job.log` preserves the original decoded job log. Artifact metadata is in `ci-observation.json`; the ZIP was not used as a substitute for capsule verification.

`read-capsule-r2.js` exposes the file-only `readSourceCapsule(logs, expected)` reader. Supply the original job log and `expected-capsule-context.json`; it never executes embedded Python or HIA. `readback-r2.json` is the final exact readback. The r1 reader and first result are retained with the review history. The source campaign was not rerun after reader corrections.

The evidence preserves a distinct reconstructed initial lock. Its source review covers four original Linux files and fourteen regions, without inheriting the missing former lock's identity. Original-C closure, actual compilation, ELF/ABI behavior, HIA native comparison, negative native controls and Make integration remain pending. Full Linux acceptance remains HOLD.
