# Direct native HIA block caller/provider composition

The earlier pinned request geometry candidate implements
`blk_boundary_sectors -> blk_boundary_sectors_left -> get_max_io_size`
on copied scalar data. This version replaces the caller's internal copy
of remainder arithmetic with an explicit ordinary HIA typed import:

```text
import native_linux_blk_boundary_left_scalar_v1(u64,u64) -> (u64) effects(trap)
```

The separate provider export computes the exact original boundary
sectors-left arithmetic for a nonzero u32 boundary. Zero or oversized
boundaries return the adapter -EINVAL u64 status. The caller already
validates its u32 fields and calls the provider only on a nonzero selected
boundary. The caller's 72-byte input/16-byte output ABI remains otherwise
identical to the independent request candidate.

The pinned ordinary compiler emits a real undefined provider symbol
and one `R_X86_64_PLT32` relocation in the caller ELF, resolved by linking
the independently emitted provider ELF. Forward and reverse link order
both pass full original C combined-call parity and the independent
Python arithmetic model. The earlier standalone request ELF is also
replayed for equivalence. Missing and wrong-symbol providers fail
linking; an inconsistent typed import/call refuses compilation.
A deliberately incorrect provider with the same name and typed ABI does
link, but fails the numerical witness while leaving the zero-boundary
bypass unaffected. This correctly distinguishes source type checking
and symbol resolution from provider semantic qualification.

Replay with pinned source files (as required by the previous request and
geometry source locks) in one directory:

```sh
python tests/test_linux_blk_request_direct_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/scratch \
  --original /path/to/pinned-source-files
```

Scope: ordinary user-space LP64 native arithmetic only. No live request,
device, I/O, driver, kernel access or production integration.
