# Original mlock object: finite machine relation

The [complete raw report](report.json) binds the original object from source `5498375da09c73e02b05763a8b3d3854b6f63912`, CI [49789504048](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49789504048), to the unchanged analysis core.

Actual static analysis passed: 175 reachable instructions / 1,031 bytes plus two proved-unreachable UD2 instructions / 4 bytes account for all 177 instructions / 1,035 bytes. All five return partitions match the formula. Stack use is 1,272 bytes below entry RSP, or 1,280 bytes including the incoming return word. Both guards derive RCX=12 from actual data flow.

One Python checker and two read-only objdump invocations ran. Compiler, linker, subject, native-library, prelink and guest counts are zero. The [manifest](manifest.json), [source review](source-review.json), [input readback](input-readback.json) and original streams retain provenance. Raw reports were not reserialized through JavaScript numbers.

This conditional finite relation does not authenticate process/MM facts, activate syscall 12, qualify outer caller stack or architectural return, or complete Linux compatibility. The [component document](../../docs/linux-mlock-future-machine-relation.md) states assumptions and limits.
