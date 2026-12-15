# Identity-only plan for the six VM model files

This is a source synchronization plan. It changes no production or model file and executes no model. The complete six-file baseline, every top-level definition identity and the entire suffix after the first definition/class are recorded in `plan.json`.

## Exact edit boundary

| File | Allowed change |
|---|---|
| State oracle | Two source and ABI assignments |
| State cases | No byte change |
| Request oracle | Five source, ABI and state-model assignments |
| Request cases | No byte change |
| Transition oracle | Nine named provenance assignments and two exact dependency inventory rows |
| Transition cases | Final oracle hash assignment and the single top-level HIA-source assertion |

All semantic function and class bodies, helper imports, error ordering, design counts, seeds, bounded lifetimes, retained-root behavior, dormant readbacks and permanent retirement rules remain byte-identical. Inverse replacement must recover each complete original file; comparing only a set of function names is insufficient.

## Known provisional identities

The two state assignment replacements produce a 10,722-byte model with SHA-256 `2761c513443bcfeaa752da97187d6e3138bae570e3302314750b3fe8883f9d14` and Git blob `01810d32c3bfbf0b13da337318861c37f553ce25`.

Using that identity and the request source/ABI from `ff00c42ada2562968566d5d9471f7334d44a0d3b`, the five request replacements produce 11,908 bytes with SHA-256 `6c2fcb642f7172140757d8daaa745ac3b8880dd611876474401c093d01a9ae4f` and Git blob `3f1b0f89642c12e946d4548a6473a1bc97ff9ab9`.

These identities were calculated from exact source text in memory. They are proposed source bindings; this checkpoint does not install these two model files. The complete original files are recovered by the recorded inverse replacements, and their semantic suffixes remain exact.

## Inputs still required

The final transition ABI must include the adopted state `63bff1f` and request `ff00c42` contracts. Root must also provide the final integrated production-source commit for `SOURCE_CHECKPOINT`. The transition HIA identity currently reviewed is `c14e79a72ca14b6ea1e0521d808a963884e699e81068ecc53a0a6135595dee87`; it must be rechecked against that final production tree.

Until these inputs are fixed, the final transition oracle and case hashes remain null. There is no guessed ABI hash or fabricated production checkpoint. The remaining eight prerequisite model inventory rows and the original PMM, map and shadow source identities remain unchanged.

## Evidence and downstream binding

The original actual MODEL_ONLY_PASS at parent-provided `9fc2ff44` remains attached to its original `bc618a94`/`f37cafd2a0efbf45219bdc00e879b46dbe684adc` inputs. The six-file synchronization grants no new model, HIA, physical ownership, zeroing, commit, syscall or runtime qualification.

Root should apply only the exact final model differences onto the current source frontier, then update each downstream auditor/host pin manifest and explicit source closure visibly. Any new model or native run must identify those new bytes. Historical evidence and embedded history hashes must not be globally replaced.

The unchanged design totals are 4,461 state entries, 4,600 request entries and 6,136 transition entries. Transition design retains 4,308 reuses, 14,100 allocation IDs, 4,684 lifetimes, 32 lifetimes retiring 48 dormant roots, and maximum five live roots / 1,294,672 payload bytes. None of those design totals was executed in this review.
