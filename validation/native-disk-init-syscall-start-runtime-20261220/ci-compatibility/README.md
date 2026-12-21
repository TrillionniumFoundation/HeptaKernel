# Runtime98 workflow compatibility repair

This isolated repair updates nine live default-runtime workflow consumers to the R2 runtime inventory of 98 native objects and 25 assembly call sites. It includes the derived syscall-start bootstrap in path filters and retained artifacts and updates current-runtime receipt fields. Historical component prefix counts and standalone transport call counts are preserved.

## Actual targeted validation

The validator used the existing R2 report, reread both real images, all 98 native input objects, and all 511 captured runtime source inputs. All 25 old current-runtime guards rejected that real R2 report. Their 25 amended guards passed. The preceding runtime-only blocks executed 204 assertion statements, with 3,379 actual assertion evaluations including loop iterations. This also exercised authenticated historical prefixes and the runtime image/source integrity checks.

The remaining 23 campaign count fields and 13 receipt count fields were compared to actual R2 values as numerical contract projections. Their complete campaigns and receipts were not executed or fabricated. The full execution report identifies each boundary and each projection.

The Python heredocs parse successfully and their AST changes are restricted to the authorized current-runtime numerical constants. The original checkout, frozen R2 inputs, original images, and seven completed qualification records are unchanged.

## Scope

This is targeted compatibility validation. It is not a pass of nine complete GitHub workflows or the 82-project matrix. No build, guest boot, or binding campaign was repeated. GitHub Actions YAML was not executed. Full Linux acceptance remains HOLD.

targeted-summary.json is the bounded summary. targeted-execution-report.json records each executed statement and contract projection. ci-workflows.patch is the complete unified diff. source-manifest.json records before/after source identities. validate_targeted.py is the actual validation program. upload-ledger.json records immutable Git blob uploads; the parent coordinator owns publication of the Git branch.
