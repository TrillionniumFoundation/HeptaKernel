# Independent saved-only graph audit: explicit regular owner + enumeration

Desktop job 1a2a08bddac-d253-e211 completed the original saved graph CLI with exit 0. All newly observed raw streams and durable job records are preserved here.

## Actual coverage

- 328 declared source files were all read by the unchanged helper. All 165 loaded project modules are declared; no missing existing project read or external project source was observed.
- All 381 frozen graph files and 16 directly consumed original qualification files were read during the helper. A separate complete readback covers all 43 qualified-tool files.
- All source, artifact and tool bytes and modes were unchanged before and after.
- Six objects, sixteen ABI records, six rel32 calls, complete linked text and 5,312 metadata bytes are bound. All ten complete export stacks pass 3 * (body + 8) + 4096 <= 65536; maximum 64,816 bytes, margin 720.
- Exactly one new read-only objdump returned 0: 307,333-byte text input, 4,135,450-byte original stdout, empty stdin/stderr, full argv/tool identity and status are retained.

New audit execution: one decoder; zero HIA compilations, native gates, subject loads/calls, privileged operations or guests. Original graph counts of thirteen HIA compiler processes and one ordinary gate are historical. The new decoder streams do not reconstruct the original build's absent raw decoder streams.

## Transport record

The first launch response timed out without a job ID. A registry cursor and an early report lookup returned INVALID_ARGUMENT. An exact retry of the original request and idempotency key reconciled the confirmed job (tool field reused=false), which then returned exit 0 without timeout/cancellation. The first transport response establishes neither execution nor non-execution. Original requests and responses are preserved. Packaging does not rerun the successful saved verifier.

## Immutable dependencies

The complete external graph archive at commit cc19281f8561dd95c29e3130e1f41f2661d8d01f, validation/native-ext2-regular-fd-stat-owner-stack-enumeration-v1-20261222/objects-r1/raw-evidence.tar.xz, is read back member by member. external-dependency.json maps all original paths to exact byte-and-mode-equal members. Current source snapshots preserve their original modes, so no source-mode override is needed.

The observer basis is the fixed B5 audit capsule at commit f853bb3d0498eb1f564ed0ce580e7e93aaf80227, archive SHA256 aded17439f2f1105bbb8e1cdbc8e70cd344ac5a489d463c6213e71d564cc2679. Its complete 189 members were independently re-read before preparation. Position-bound full-source inversion and identical eleven observer functions/classes are retained; the graph's seven original verifier functions are unchanged.

Restore the external graph with its full manifest and dependency mappings, then this capsule. Any future replay needs a new audit output directory. No running kernel, physical ownership, user-pointer transfer, default image or privileged guest is qualified.
