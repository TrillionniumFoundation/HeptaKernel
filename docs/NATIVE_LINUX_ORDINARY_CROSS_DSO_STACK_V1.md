# Ordinary external cross-DSO stack proof

This is a separate static qualification of the exact two already verified
ordinary DSO pairs. No native source, actual ELF bytes, dynamic relocation,
original gate or kernel state is modified. For each link order:
the immutable extension and math ELF text is decoded byte-for-byte;
all eight extension JUMP_SLOT entries are tied to their original raw
RIP-relative no-stack JMP stubs and exact math symbol offsets. The original
direct CALL bytes determine all 22 call sites. The extension declares
one exact math dependency, SYMBOLIC/BIND_NOW and NOW. In a separate
local loader process the complete loaded text of both exact libraries is
read back; every resolved GOT slot points to the exact expected math
function address. The previous direct C process also observed one math
provider, one extension and no combined old pack.

The analysis binds the original PLT-entry target to the already resolved
math entry, without rewriting an ELF or the original decoder. The original
call accounts for its return address; the actual eager tail JMP adds no
stack. The math text is given a disjoint synthetic analysis address
interval, preserving relative machine-code targets. The original
path-sensitive stack analyzer is reused at its exact SHA. Its limited
register-only scalar instruction extensions retain exact bytes and
memory/SP negative controls; no privileged operations are admitted in
the reachable ordinary graph. Actual static controls reject a wrong
first JMP opcode, GOT offset and missing BIND_NOW declaration.

Every one of the former 124 direct exports in each link order has exactly
the same computed raw and conservative stack bounds as the original
ordinary pack. The unchanged margin is 3*(raw+8)+4096 with capacity
16,384 bytes; maximum 15,568, leaving 816 bytes. The two independent
proof passes each cover 15,365 reachable instructions per order,
eight actual eager bindings and 22 actual cross-object CALL sites.
Existing actual 16KiB protected user-space C stack evidence remains valid.

This is conditional on the exact library bytes and the actual verified
eager loader binding, with no arbitrary provider substitution. It is a
scoped ordinary user-space static stack proof, neither a new typed gate
acceptance nor a real kernel, interrupt, bootstrap, privilege or production
callchain qualification. Whole Linux remains HOLD.
