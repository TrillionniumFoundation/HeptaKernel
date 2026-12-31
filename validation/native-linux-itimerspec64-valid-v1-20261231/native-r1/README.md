# itimerspec64_valid: original-C builder contracts

The two new original-C builder files passed their first **22 contract tests**. The captured output records no failures or errors and exit 0. The [completed source qualification](../source-r1/README.md) remains unchanged.

The builder binds the exact 3,572-byte C translation unit, six original Linux files and nine unchanged definition regions. Its interface is a genuine C bool result from a const pointer to a 32-byte, eight-byte-aligned itimerspec64 object. It retains separate-code and rosegment. A successful real reference build must record two C compilations and seven GNU driver processes, pass the existing dependency/ELF gates and compare both complete output files.

These tests use synthetic saved-report fixtures and negative controls. They cover source/tool identities, bool signatures, exact flags, process receipts, diagnostic rejection, cleanup/signals, dependencies, ELF spans and complete output equality. They did not invoke a compiler, decoder, reference/subject library or native target. Native compilation and HIA/C comparison remain pending.

## Completed evidence

- [Contract result](native-reference-contracts.json)
- [Complete unittest output](captures/native-reference-contracts/stderr)
- [Actual process record](captures/native-reference-contracts/process.json)
- [Initial materialization](input-materialization-r1/report.json)
- [Initial input identities](preparation/initial-input-manifest.json)
- [Input-copy source](preparation/materialize-inputs.py)
- [Two-file preparation manifest](preparation/native-reference-source-manifest.json)
- [Complete drafts and reviews](preparation/native-reference-source-history.json)
- [Builder independent review](preparation/native-reference-builder-review.json)
- [Contract independent review](preparation/native-reference-contract-review.json)

The isolated worktree contains 178 declared source files (2,125,070 bytes) and 43 previously qualified tool files (10,241,934 bytes). All inherited source, tool and external-tool identities were retained. This is an initial input set; complete native source freezing is a separate later step. Default kernel adoption remains false and full Linux acceptance remains HOLD.
