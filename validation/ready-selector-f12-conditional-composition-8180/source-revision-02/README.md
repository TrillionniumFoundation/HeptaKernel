# f12 composition revision 2: source only

This revision follows the retained first failure `cfc258` (exit1). The original source `983301bc5b8bc27bc039519e49d769c7684ec7b8`, original source-stage READY `b16999c08259874a46955bcc207fa83e245a32b9` and actual failure READY `4cc286560ed514cecafae94802f2fac5b2b7ab1a` remain immutable.

Exactly two source regions change. The helper-contract assertion now requires the saved list `["0","18446744073709551615"]`, result type `u64`, result bits `64` and the existing top-level `selector_result_not_narrowed_below_u64 is True`. This binds the unchanged full return domain. It neither narrows that domain nor changes the helper theorem. The second change allows only the separate `data-02` output directory, preserving the first failed output.

The complete forward and inverse source relation is recorded. Only `source_controls` and `main` differ; the other 36 top-level definitions, all twenty complete input pins, graph/trace joins, eight refusal controls, scope, resource limits and failure handling remain byte-for-byte unchanged. The original written conditional argument `b14038579a066c0a850c4e2762a1cabc780fece2` remains applicable under its stated limits.

The revised source and recipe have been created and completely read back as immutable Git blobs. **The revised method has not been invoked.** At source freezing, the executor was offline. The local revised file has not been instantiated, no revised AST/preflight result exists, and `data-02` freshness has not been observed. The prospective recipe is not a claim that these local paths exist or are currently fresh.

Before a first new observation, the complete source and recipe require ROOT and independent review, an explicit new ROOT authorization, and a new complete input/source preflight with exclusive output absence. The original failed method must not be run again. On any new failure, retain its original terminal and complete streams without retrying that same source.

The failed method did not complete its own postreads. The attempted new standard-library post-failure reader could not start because of executor transport loss. That limitation is retained in the first-failure packet; it has not been replaced by a synthetic success.

This work only joins already saved data and conditional relations. No old proof, decoder, compiler, target, loader, atomic instruction, fence or guest has been called. The normal primitive remains a written premise, all original strong isolation/noninterference conditions remain, and no unconditional caller or whole-kernel qualification is asserted.
