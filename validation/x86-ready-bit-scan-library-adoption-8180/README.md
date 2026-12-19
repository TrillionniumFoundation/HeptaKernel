# Ready bit-scan ordinary library adoption

The supplemental scalar catalog now contains six entries. Its five existing
component blocks and all schema, compiler and metadata-profile fields remain
unchanged. The exact reversible insertion and scope update are recorded in
[catalog-edit.json](catalog-edit.json).

Selecting `ready-bit-scan` resolves `bit-scan` first and includes each component
once. The new import binds the existing fls64 signature and borrowed-view
contract; the canonical PLT32 relocation at offset 1,374 is explicit. Selecting
`all` resolves six components, within the unchanged ten-component limit.

The actual data-only check used the fixed builder's 15 unmodified pure
functions and 11 constants, installed by Python AST without importing its
execution entry points. It accepted both catalogs, retained all previous
selections and checked both complete existing ELF objects, metadata, symbols
and relocation records. The original terminal `a19c7b` exited 0. The complete
result is [data-result.json](data-result.json). This check made zero compiler,
linker or native calls. A six-component whole-library build remains unrun.

The separately recorded ordinary C composition passed 345,052 calls and 7,100
complete scalar-mask cycles, with 309,663 selected, 2,212 idle and 33,177 invalid
returns. Its source/provider text and sole relocation, and all 1,664 metadata
bytes, match the saved linked executable. The complete original result is at
[actual-result.json](../x86-ready-bit-scan-native-8180/actual-01/actual-result.json).
Those are existing observations; this catalog update did not repeat them.

The component's finite scalar qualification does not establish a scheduler
caller, preemption, all u64 masks or whole-kernel completion. Existing provider
qualifications and all original failure/unknown histories remain separate.
