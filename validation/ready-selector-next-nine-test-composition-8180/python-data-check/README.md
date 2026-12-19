# New helper source-data execution

This packet records the first actual Python source-data checks of the fixed candidate `tests/x86_ready_caller_source_support.py` (Git `61fd56f663db8070446e30f72b422f32931f6d01`). It is separate from the original native scheduler tests and from the compiler campaign. No old test, kernel object, guest, or saved producer was executed.

## Original failed observation

The first observer `ee5968075380b72bf8477151683c93f870cc88b1` exited with code 1 at original terminal `947ffa`. Its attempted `ast.literal_eval` encountered the existing five-export dictionary comprehension inside an old test's file table. The new helper's twelve declarations had been bound, but helper calls started, returned, and raised were all zero. The complete FAIL report, stderr, empty stdout, and terminal/materialization record are retained under `first-attempt-failure/`. That result has not been changed or counted as a passing check.

## Corrected data observer

The distinct observer `74ebf1160cba53f154ae0ac3ac473c6291e8bc96` changes only `literal_files` and two data-plumbing lines in `run_cases`; thirteen other complete top-level definitions remain unchanged. `alias-data-source-correction.json` records all three exact forward and inverse replacements. It reads only source filename and object-digest literals as values. Each old alias expression is saved verbatim and as a full AST representation with `evaluated: false`. No old AST node is compiled or executed.

The candidate helper remains byte-for-byte unchanged. The 37 fixed input files total 1,176,172 bytes: the candidate helper, 26 complete HIA sources totaling 746,754 bytes, nine old composer sources as data, and the nine-candidate source manifest. The manifest is `ac0b4901cca890f3a4746467676851dc81a037d0`.

ROOT independently read the complete corrected observer and its exact source relation before the distinct `data-02` invocation. That invocation exited 0 at original terminal `c24434`; stderr is empty. Its complete 116,925-byte report is `66a56aaa389585ffe994f778ca040c22785f7544`, SHA-256 `54821a2911cbaeeb73b755f0ecf23053fc41d90936f4fe9f6109df457338de34`.

## Actual data outcomes

The fixed helper was called thirteen times. Ten returned complete byte-for-byte expected results: the nine frozen composer source sets and one complete 26-role source set. All original source mappings remained unchanged. The checks include the retained composition relationships, later reserved-source prefix assertions, and the two stack source assertions. These are source relationships, not a machine-stack or native runtime result.

Three deliberately broken source relationships raised their precise expected `ValueError`: a missing inherited idle-compensation parent, a retained rollback copy calling the old selector, and a changed shared private canonical pair. These rejected calls are included in thirteen total calls; they are not unexpected execution failures.

All 37 complete input files, the input manifest, and the observer were read back unchanged. Only the twelve candidate helper definitions execute, using the specified limited standard-library namespace. The old project's import statements, old test functions, HIA sources, and output objects are never executed. Object-digest maintenance is supplied by a separate packet bound to the new compiler's complete original outputs.

The final V8 data join initially compared JSON object insertion order and rejected a sorted-key representation of the identical input metadata. Its diagnostic is preserved. Order-independent comparison of complete object fields, while preserving array order, confirms all 37 inputs. This changed no original report and did not rerun either observer or helper.

## Qualification

The observed status is `NEW_HELPER_AST_AND_PURE_SOURCE_DATA_PASS`. It establishes the new helper's behavior on these complete source-data inputs and three refusal boundaries. It does not run the old native tests, inherit the old 196-case stack runtime qualification, establish scheduler behavior, or qualify full Linux. The historical failure and the later successful source-data run remain separate, immutable records.
