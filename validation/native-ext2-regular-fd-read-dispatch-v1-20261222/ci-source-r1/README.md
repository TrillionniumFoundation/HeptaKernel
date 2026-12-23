# B9 ordinary CI source qualification

This capsule preserves the three new CI source files, complete original-driver and
test reversals, source-only controls, both attempts, and original command/status/
stdout/stderr records. It does not contain a newly executed HIA compilation,
admission gate, subject library load, native call, privileged operation, guest, or
workflow dispatch.

## Observed result

- First source-test job `1a2a134b14f-d253-fac2` failed during import because the
  private component copy lacked the existing `tools/runtime_build_processes.py`.
  It never reached unittest or a child command. The original report retains its
  null test-count field and complete traceback; it is not relabeled PASS.
- The new private preparation copied that exact 2,401-byte published helper from
  commit `471fee5d7340ea948bf10239a2ae82a8165dd1de`, Git blob
  `64061a3461ff78dbedddf046efaba1f2510d35e3`.
  The three proposed production sources were unchanged.
- R2 job `1a2a13678e0-d253-fb0b` finished with authoritative exit 0 and no
  cancellation or timeout. All 20 tests passed in 125.727 seconds. It recorded
  378 declared inputs, exactly 378 actual project reads, and 173 loaded project
  modules. All 383 physical source files retained their complete bytes and modes.
- The only two child commands were the original ordinary Python exit-7 and
  one-second-timeout controls. Their complete raw output, original return values,
  and group cleanup records are preserved. No host observer was imported.

The synthetic report fixtures are explicitly marked. Their 1,804-call and
four-cohort counters describe schema admission fixtures; these source tests did
not execute those native calls. Separate original native and saved compact
records are retained as source-design provenance, with their exact original
byte identities. Their execution belongs to the separately published host
cohort.

## Contents and restoration

`source/` contains the complete final private source tree, including the fixed
old 43-tool capsule as an ordinary captured input. `source-tests-r2/inputs/`
retains all 378 original snapshots. `preparation-r1/`,
`publication-r1/`, `source-tests-r1/`, and `preparation-r2/` preserve the
source derivation, first failure, helper restoration, and all created blob
receipts. `original-jobs/` preserves all 13 files from each of five completed
durable jobs.

The manifest maps the complete older 382-file candidate and original 371-file
component source sets to exact archive members. A differing historical source
or mode is retained under `historical-variants/`; no old path is silently
redirected to changed bytes. Restore these maps only into separate review
locations. The original source and graph trees were not edited by packaging.

Every archive member is regular, has an exact mode/length/SHA-256/Git blob
receipt, and was fully reread against the captured source. The member set,
payload sum, and all captured original-file identities were rechecked after
compression. Archive-integrity PASS is distinct from the preserved first
source-test FAIL.

## Source changes and limits

Fourteen complete old driver functions are byte-identical. Six functions change
only graph selection, source discovery, command plan, report validation, or
schema names; two new functions implement full literal-model dependency
discovery and the four distinct lifecycle cohorts. Position-bound reverse
edits recover both entire original source files. The complete function texts
and diffs are included.

The existing workflow is a pinned historical baseline, not a newly installed
trigger. The existing Make fragment and build guide remain unchanged in the
production proposal. No absent future workflow is required. The CI source
captures the build guide and all literal `MODEL_INPUTS` and `MODEL_PINS`
additions without importing a host observer.

Future CI must run its own fresh ordinary graph and host/saved stages. This
source evidence cannot qualify such a run in advance. The fixed standalone
stack policy remains `3 * (complete_body_bound + 8) + 4096 <= 65536`.
The proposed later workflow envelope is documented separately; no workflow was
started here.
