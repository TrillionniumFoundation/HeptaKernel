# Independent byte review of the two scalar compilation records

The retained compilation evidence passes this independent read-only review. The reviewer did not run the compiler, observer, Python builder, linker, or any generated object. The original report records four successful compiler calls made by the owner: two for each new scalar source. This review checks that report against the complete retained sources, tools, stderr files, and objects.

## Bound original evidence

The original report is 8,628 bytes, Git blob `98d7c36bbcd135f8a339372a6b811928a63204f2`, SHA-256 `53b9e5437b96eca9da2e2eba1c5db2a4953b54aac55f09f1b41437ffc3ecb604`. The observer is `1a96745c5da37eaa92f90de7dc5e80197e124e48` (10,872 bytes); the unchanged builder is `9409ff448da41343935c761ab458cefb1dce706a` (33,011 bytes). Both were read as complete source text. Their relevant relationship is precise: the observer invokes only the builder's `canonical_object` data checker after each pair of compiler outputs; it does not invoke the builder's CLI or build functions. The builder's module guard excludes its CLI under the observer's selected run name.

The retained compiler bytes match Git blob `56a78bd57f33313b8ecbec3a87cf10794940956f`, 810,457 bytes, SHA-256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`. This reviewer only read those bytes. Four zero exit codes are observations retained in the original owner's report, not new executions by this reviewer. All four saved stderr files are independently confirmed empty.

| Source | Each object | Text | ABI metadata | External relocations |
| --- | ---: | ---: | ---: | --- |
| `linux_ns_time_pair.hepta.in`, `e43b9d61a39a7d3c27772270493eeedefb920d49` | 3,968 B | 2,476 B | 672 B | None |
| `x86_ready_choose_bit_scan.hepta.in`, `e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c` | 3,096 B | 1,597 B | 672 B | One `native_linux_fls64` PLT32 call |

The time-pair objects are both `e34be1f63e9d662bcd92c354c760db0689ce061f`; the ready objects are both `00bfb86a8087279d831e8b56691a7f3e401625ca`. Equality was checked on the entire original byte arrays, not inferred from a prefix or section hash.

## What the independent data method checked

`verify-saved-compilation.mjs` ran once under Node as a read-only byte parser. It wholly read and reread fourteen original files. It independently reconstructed the source-declared export/import signatures, the full ELF64 x86-64 relocatable layout, all eight section records, both complete string tables, every symbol, all padding, and every ABI metadata byte. The object section table ends exactly at EOF.

Each metadata payload is 32 header bytes plus two 320-byte records. The time-pair records are its two exports with `(mutbuf,u64)->u32`, write/trap effects, and contract 1. The ready records are its `(u64,u64,u64)->u64` export and `(u64)->u32` `native_linux_fls64` import, trap effects, and contract 1. The private time-pair helper is absent from the public records.

The ready object's sole relocation is at text offset 1,374, symbol index 3, type 4, addend -4. The preceding opcode and four zero displacement bytes match a canonical CALL patch. Its target name, argument/result types, effect mask, contract, and source-level external-call count agree. The report's relocation offset is an observed object location; it is not an independent source-to-machine-code correctness proof.

The time-pair metadata identity is `a66b14c3c955e3ccc75d9468ba04e13068a8fb63`, SHA-256 `579bef0c7ba4cb7b20b2b9fc07ec8d7e24ab7597e41cfa2c304de95464f90d22`. The ready metadata is `6592a24477500955da70f19a47492abe1dae0c4d`, SHA-256 `cae4205ef6bae36f17cc3faa68b19bb7af3a5153cbf14cdbfbae11233243648c`.

## Scope and retained method

The original four compilations are not repeated. The method is retained exactly as executed against the owner's sibling `root-scalar-compile-01` and `root-build-inputs` staging directories. Replaying it requires reconstructing that data layout from the pinned evidence; it is not an execution controller. `result.json` contains the complete independent parsed records.

This is compilation and object-structure evidence. It does not establish native function behavior, a resolved provider link, actual caller adoption, guest behavior, or complete Linux acceptance. Runtime qualification remains false. No interrupted or paused native task was resumed.
