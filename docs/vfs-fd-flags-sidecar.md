# Generation-bound descriptor flag sidecar (experimental HOLD)

Exact parent HeptaKernel #429, 1fa7acbe14a8790af63139b94dcf4e5af86bdd47.
This new native HIA component implements the per-descriptor FD_CLOEXEC bit
without changing any inherited descriptor-table row or open-file description.
It does not implement a guest fcntl syscall or an exec-time close operation.

The caller supplies stable, exclusive, disjoint request/reply/state buffers.
State is the existing N*32-byte descriptor prefix followed by N*16-byte
sidecar rows (generation, flags), with 0 <= N <= 64. All integers are LE u64.
The 40-byte request is (operation, fd, expected generation, argument, N):
0 gets flags (argument ignored), 1 sets flags (argument & 1). The reply
is 24 bytes (status, signed errno in two's complement, value). Short output
returns 1 without writes; malformed shape, target row, or sidecar returns 2
with zero reply payload. Unknown operation returns EINVAL; out-of-range,
vacant, or stale descriptor returns EBADF. Neither refusal changes state.
The addressed live descriptor must match the expected generation, and the
sidecar must match that same generation and have no unknown flag bits.
SET changes only the addressed sidecar flags word; it returns zero.
GET returns the bit without changing state. Shared object identity does not
imply shared descriptor flags.

The sidecar is a separate experimental ABI; lifecycle functions do not yet
initialize/reset it. The test uses actual prior native dup/close/reuse
operations, demonstrates stale descriptor and stale sidecar rejection, then
explicitly rebinds a fresh zero flag row in the fixture. It never treats this
fixture reset as native lifecycle integration. Linux F_GETFD/F_SETFD is
exercised on two aliases of a real shared file description, with both set
and clear on both descriptors and ignored argument bits. No F_DUPFD_CLOEXEC,
exec-time close, arbitrary tables, concurrent writer protection, task
isolation or complete Linux qualification is claimed.

Local locked compiler: 24,134 differential calls, eight protected-edge calls,
64 real Linux histories, one real native close/reuse history and four
independently compiled controls; two reports match. Parent #429 test also
passes with 958 accepted / 5,743 refused native cases. The first local
oracle had a parity-correlated Linux fixture (one alias only odd inputs);
the revised test independently varies each alias and flag argument.
No original acceptance gate, production compiler pin or historical failure
is modified.
