# Original GitHub source-equivalence result

The original first-attempt run [50452254202](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50452254202), job `155672826758`, completed successfully at source commit `7239c198d8ac3525be943a883802204e46537c96`. Its retained source-data step recorded 92.85898189699999 seconds. No workflow rerun or cancellation was requested.

The fixed source checker establishes the unsigned source relation for all 2,080 valid count/cursor pairs and every 64-bit mask in each pair, the all-unsigned guard partition, and the fls64 bit-length relation. The result also retains all 256 arithmetic/Boolean controls and four mutation controls. The complete result is `originals/result.json`, 639,400 bytes, SHA-256 `6e7e344f7b968b5f42e0b06f29100d1aa4252f00758364c8c5c377ced307c728`.

## Complete original data

`original-job.log` preserves all 987,330 bytes returned by the original job-log endpoint. Its nine file records and every ordered Base64 part were decoded and independently hashed, yielding 701,819 complete original bytes: the model, request, workflow, three HIA source inputs, complete stdout, empty stderr, and result. All six fixed input identities match the original source request. The 64 progress rows and final result receipt in stdout match the complete result.

The run, job and artifact API responses are retained alongside the data. The artifact inventory lists artifact `17295839280`, 53,354 bytes, digest `sha256:216a10b497f6e7c2e199cd1c32a3072223c494ebad5638fdc4aa7d7ac42f36db`. That ZIP was not downloaded for this review; the nine original files were fully recovered from the original job log instead.

## Comparison with the completed local observation

The complete GitHub result and the previously published local result `da552533be966fcaf72f5fdd950943bd8cad1e95` have exactly four recursive differences: the three source-file absolute paths and the observed elapsed time. Every other value, including all 2,080 relation rows, all 64 BDD partition records, the guard proof, and the controls, is equal. The local terminal and result remain under `../actual-local-03/`.

Both observations use the same fixed source checker. They are two completed host observations of that checker, not two independent formal proof engines. Their evidence concerns the declared pure unsigned HIA operation fragment. HIA compiler correctness, emitted-machine-code semantics, atomic scheduler behavior, IRQ or nested-stack behavior, guest execution, and full Linux compatibility remain separate requirements. No HIA compiler, generated kernel object, guest, or old project test was run by this CI.
