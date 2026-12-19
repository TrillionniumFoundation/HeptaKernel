# First independent f11 saved-data review: retained failure

The only call to reader 5dca2db2f38682821a21904e3ac099301e2dac28 returned exit 1 in original chunk 53ac2d. It stopped while joining the complete raw control-flow graph. The decoder names its three RET endpoints `return_to_caller`, whereas this reader accepted only `return` for that endpoint representation. This is a new reader schema mismatch; it is not a failure of the original preproof, decoder, or target.

The original stdout is empty. The complete 31,075-byte stderr equals the failure.json bytes, with the first exception and all nineteen complete before/after input and method receipts. All nineteen saved whole identities and stable stat records agree. No successful saved-data-review.json exists. Later trace and entry joins were not reached, and no success result is claimed.

The frozen source-stage a59d90f2d690cfac4c9782cc135dda80c36ee1e5, source, recipe, and this first failure remain immutable. This source will not be repeated. Any repair must be a distinct source and recipe, a fresh output directory, complete source review, and a new explicit first-call gate. The original author proof, decoder, compiler, object, guest, and stopped paths were not called.

Raw inputs are the eighteen complete fixed files in the source-stage recipe and original custody references; this package retains their actual loaded and postread identities in the complete failure. Their prior archives remain the complete raw custody source.
