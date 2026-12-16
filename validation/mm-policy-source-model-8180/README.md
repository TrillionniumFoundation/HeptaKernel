# MM policy source-model evidence

This directory preserves the original bounded Python source-model observations
for frozen snapshot and MM policy payload HIA. Every compiler, linker, native
component, native library and guest execution counter in this package is zero.

The snapshot report binds 575 component export source-model calls and 44
separate evaluator controls. The payload report binds 1,478 component export
source-model calls. Counts describe these concrete enumerated cases and do not
claim native qualification, full language semantics or Linux compatibility.

`delivery-manifest.json` binds the complete model, independent payload driver,
documentation, original reports, full case receipts, lowering references and
independent reviews by byte count, SHA256 and Git identity. Reports retain their
original execution paths; the manifest supplies repository delivery paths.

The model and payload driver are fixed separate files. The payload driver loads
the exact verified model bytes directly, avoiding unchecked Python bytecode
caches. The HIA is always data for an explicit parser and bounded interpreter.

See `docs/mm-policy-source-model.md` for operations, boundaries, actual case
counts, source identities and reproduction commands. Real process/MM authority,
lifetime, synchronization and policy producers remain external obligations.
