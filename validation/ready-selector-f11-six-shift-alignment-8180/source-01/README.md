# f11 saved shift and alignment relation

This new data-only join connects the actual pre-atomic result from `95fb61` to the source bounds for all six checked shifts and the separate alignment guard. It reads the complete saved proof, source, object bytes, decoder result and original execution records. It does not invoke any prior producer, load the object, transfer machine instructions or execute a target.

## Fixed relations

| Source result | Count | Count range under its original entry route | Guard UD2 |
| --- | --- | --- | --- |
| decode.g | shift | 32 | 18940 |
| decode.upper | n | 1–32 | 18996 |
| decode.depbit | dep | 0–31 | 19062 |
| decode.selbit | sel | 0–31 | 19094 |
| compensate.afterhigh | sh | 32 | 19691 |
| compensate.rollbackhigh | sh | 32 | 19723 |

Each relation checks the actual full RCX qword load, exact `CMP RCX,64`, the fresh CF consumed by JB, both branch destinations, the checked source operation and the resulting full-qword store. The three nonconstant counts are structurally substituted through the saved entry parameter bindings. The original positive guards imply `1 <= n <= 32` and `0 <= dep,sel < n`; their shift-failure conditions therefore contradict those bounds. The three constant-count trap routes have a saved literal-false condition.

The separate raw alignment sequence at 19783–19795 is checked against the saved full RDX address, low-byte TEST, fresh ZF and exact JE destinations. For every u64 address `a = 256q + r`, `low8(a) & 7 = a & 7`. The positive source conjunction supplies `a & 7 = 0`. Its saved derivation path starts with the condition-array index; subsequent indices select boolean-conjunction operands. Independent review found this distinction before the first join invocation and the exact one-span correction is retained.

## Preparation and execution boundary

The frozen method is `952283572dd39a9e8de41e77e3bf30293f842392`, 30,647 bytes. The recipe fixes nineteen inputs totaling 5,943,843 bytes, all twenty method/input afterreads, exclusive output paths, cleared environment, 60-second external deadline and fixed resource limits.

New preparation `8fb3c1` completed with exit 0: all nineteen inputs, new method and recipe were read in full before and after an AST-only check, totaling 21 files and 5,983,078 bytes. The join itself has not been invoked in this source package. The earlier draft and exact revision remain available as history.

The prospective join preserves all eleven original preproof premises. Numeric range and alignment do not establish memory mappings, access permissions, physical nonaliasing, atomic or fence behavior, interrupt/SMP authority or whole-kernel correctness. Composition beneath f10 also requires isolation from the complete live parent activation and external argument/result regions.

The five new finite refusal controls affect saved metadata only: a nonboundary guard target, wrong full count cell, wrong CF writer, missing entry upper bound, and a wrong low-byte projection. They execute neither modified target code nor a prior author method.
