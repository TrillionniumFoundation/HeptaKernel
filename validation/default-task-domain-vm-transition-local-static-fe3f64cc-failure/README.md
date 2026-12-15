# fe3f transition: complete static failure

Source: fe3f64cc127fb49acb3c44c65b00292d8ec4cca4, tree 1f798789405d9960959fbdbf788ca138b264e8d8.

The actual command ran at 2026-12-15 07:55:27.383795–07:57:43.692418 UTC, took 136.3086593150001 seconds and returned 1. **FAIL remains the result.**

All eight final whole objects were produced. The original graph retained 44 object compilations and eight native gates. All fifteen export analyses completed, with thirteen original exports passing. The fixed policy remains 3*(C+8)+4096<=65536.

| Export | Measured C | Required bytes | Result |
| --- | ---: | ---: | --- |
| transition prepare | 23704 | 75232 | FAIL |
| transition validate | 24632 | 78016 | FAIL |
| original request prepare | 20008 | 64144 | PASS |
| original request validate | 20024 | 64192 | PASS |
| original state init | 20328 | 65104 | PASS |
| original state stage check | 18712 | 60256 | PASS |

The complete stack JSON retains every result and critical path. Source/native mapping matched the complete direct-call order of all 55 internal transition functions.

## Full archive

The thirteen ordered parts reconstruct a 6,318,312-byte tar.xz with SHA-256:
063f39e352d8c68a6fb8335de42daa4c31e43c8031846279b99e002f3f588b25.

The manifest binds 2,106 original payload files, 75,336,681 bytes. Every tar member, mode, identity and ordered part was completely reread. It includes 233 source snapshots (all 225 required inputs), all native outputs, raw commands/errors, materialization and repair records, source/native mapping, execution/packaging scripts, input packet and the original released producer ZIP.

The native report lists 1,855 outputs/46,384,077 bytes and excludes itself. Including that original 1,217,925-byte report gives 1,856 output files/47,602,002 bytes. archive-output-accounting.json preserves the packaging assertion and correction. Initial source-closure preparation failures and exact repairs are preserved; they occurred before compilation. No build was repeated for packaging.

There were zero new producer bootstraps and zero subject/provider entries, guest entries, physical accesses, zero completions or publications. Original native compiler and gate executions remain part of this build. The independently compiled request/pages/shadow references retain their own identities and results.

Host behavior, hardware task provenance, resident placement, physical zeroing, publication, commit, syscall completion and full Linux acceptance remain unqualified by this failure. Full Linux acceptance is **HOLD**.
