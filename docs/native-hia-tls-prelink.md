# Native TLS graph admission

`src/hia_tls_prelink.hepta` admits a bounded graph of original ELF64 HIA
objects before linking. It preserves each producer's metadata and binds
every imported function to one provider with the same complete signature.
The implementation is HIA compiled by the existing locked ordinary native
compiler. Python authors its HIA input and transports buffers to the gate.

The graph has at most 24 objects, 1,024 ABI records, 16 MiB of input, a
65,536-byte workspace and a 256-byte result. Object rows, records, dependency
matrix and ordering workspace are disjoint. Objects retain their own formats:

| Contract | Metadata | Allowed role |
| --- | --- | --- |
| 1 | `.hia.abi` / `HIALVW01` | Ordinary functions with ordinary effects |
| 7 | `.hia.kbuf` / `HIAKBF01` | Exact TLS snapshot or typed usercopy terminal |
| 8 | `.hia.ktls` / `HIAKTL01` | Exact TLS SET terminal |
| 9 | `.hia.tcabi` / `HIATLC01` | TLS caller with explicitly declared terminal imports |

The existing snapshot source uses contract 7. The SET source uses contract 8.
Their headers and full objects remain unchanged. Contract 9 cannot substitute
an ordinary arithmetic provider for either terminal. Ordinary importers cannot
acquire a privileged provider through a matching symbol name.

The exact privileged signatures are `native_x86_tls_snapshot(mutbuf) -> u64`
with effects 28, `native_x86_tls_set_commit(readbuf,mutbuf,u32,u64) -> u64`
with effects 62, and `native_disk_init_usercopy(readbuf,readbuf,mutbuf) -> u64`
with effects 30. The last signature reserves a typed contract-7 provider;
the legacy raw scalar usercopy object is not admitted under that name by this
gate. The current qualification graph uses the real snapshot and SET objects.

Admission checks the complete ELF layout, section names and metadata magic,
contract and effect bits, all argument types and register-word counts,
export ranges, symbol bindings and external call relocations. It rejects
overlapping exports, duplicate providers, unresolved imports, incompatible
signatures and cyclic object dependencies. Success returns an ordering in
which every provider precedes its callers. Refusal leaves the output unchanged.

`tools/hia_tls_prelink.py` seals the exact object bytes in Linux memfds before
the native gate runs. The linker receives those same sealed descriptors in the
admitted order. A separate final-image observer checks every original text
byte after applying only the declared `rel32` relocations, every export
address and size, and the complete concatenated metadata for each profile.
It also verifies that the final image contains no unresolved symbol or
remaining relocation. No privileged object is loaded into the host process.

## Verification

The qualification test compiles a real TLS-call source, the original snapshot
and SET sources, and an ordinary helper with their native producers. It checks
all 24 permutations of that graph, a valid 24-object graph, the 25-object
boundary, missing/duplicate providers, ordinary signature mismatch, cycles,
unknown contracts, incorrect terminal import effects/types and overlapping
export ranges. It links the admitted original graph and independently rejects
a changed final text image without executing that image.

The December 15 qualification passed **40 native gate calls**. Only the ordinary
gate executed during this campaign; privileged graph calls and guest boots
were zero. Evidence is retained in `validation/tls-prelink-20261215/`.

```sh
python3 -I -S -B tests/test_hia_tls_prelink.py \
  --core-compiler /path/to/native-compiler \
  --ordinary-compiler /path/to/disjoint-compiler/compiler-rebuilt-2 \
  --tlscall-compiler /path/to/tlscall-compiler/compiler-rebuilt-2 \
  --tls-compiler /path/to/kernel-tls-compiler/compiler-3 \
  --output build/tls-prelink-qualification
```

Producer provenance, current-task identity, exclusive hardware ownership,
stack sizing and the complete syscall route remain responsibilities of the
consuming kernel build. This gate closes native object-graph admission for
the stated profiles. Whole Linux acceptance remains HOLD.
