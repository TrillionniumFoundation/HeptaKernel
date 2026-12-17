# Mapping-classifier Python author check

The already frozen source author was checked after the executor recovered.
This is a separate source-authoring receipt. The initial source-only delivery
manifest and all HIA, ABI, proof, author and document bytes remain unchanged.

The exact author is Git blob
9acdb181b8e1b11985a5d59017e1ce087d9d45ba, SHA256
42c5427ca66d2e74bae727c074f397bdb9d4e9a70d7ca4bdae7bd29b1d03855a.
Its source batch is commit
13309f5cacad23e056c9b68da114ee6a3fe3d9ec.

Python 3.12.16 parsed that author's AST once. The same source was then invoked
in isolated Python mode twice: a write to a fresh generated directory, and a
check of that directory. Both processes returned zero with empty stderr.
Each stdout is byte-identical to its separately saved original author
receipt.

All eight generated products match the original frozen bytes. The author
checked 17 pinned inputs totaling 538,130 bytes. The outer runner bound all
27 source-delivery materials, totaling 656,729 bytes, and reread its source,
the inputs, generated products, child reports and streams before producing
its final receipt.

The authoritative raw combined report is retained as
validation/linux-vm-mapping-class-author-8180/report.json, Git blob
b82f373d999061483a8b17db8ec70b2e10a5e258, SHA256
82f4611403d24b88630c79b1354fab23df00cf23c6f25aaec8ffcbeaf82a0572.
The AST receipt, both complete reports, four original child streams, exact
runner and all eight generated products are retained alongside it.

The outer exec tool returned exit code zero and a short PASS summary.
Separate outer stdout/stderr files were not captured; the corresponding
observation file preserves that distinction. No empty outer stderr file is
invented.

This run performed zero HIA interpreter entries, original native compiler
or linker invocations, subject/provider entries, HIA native-library loads,
or guests. It establishes Python syntax admission and deterministic source
reproduction. It supplies no native object, machine-code, stack, live-MM
authority, runtime integration or full Linux compatibility evidence.
