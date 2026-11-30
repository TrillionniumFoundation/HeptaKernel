# Bounded native descriptor routing (HOLD)

The pinned HIA compiler builds the f0 entry point of src/vfs_fd_route.hepta.
It takes three stable, disjoint buffers: request, reply and a trusted routing
snapshot. The host ABI represents the snapshot as a mutbuf, but the HIA
component never writes it. The snapshot is a bounded input to this planner;
it does not install a kernel file or generate a capability.

All wire words are little-endian u64. The request is exactly 24 bytes:
descriptor index, expected slot generation and route selection (0 read,
1 write, 2 stat). The zero to 64 snapshot records are each 32 bytes:
generation, nonzero opaque object identifier, access mask (bit 0 read,
bit 1 write), reserved zero. A closed slot has zero object and mode; its
generation may be retained. Only the selected slot is decoded. By checking
the index against the slot count before multiplying, every selected record
fits inside the supplied snapshot.

The 40-byte reply is status, signed errno encoded as two's complement, object
identifier, generation and access mask. Short output returns status 1 without
writes. Invalid wire shape, unsupported route or corrupt selected row gives
status 2 with remaining words cleared. Missing, closed, stale or access-denied
descriptor gives status 0 and EBADF with no route fields. An admitted plan
returns selected row fields. Stat requires a live slot, not its read/write bits.
The cookie is internal to the proposed HIA handoff, not a Linux syscall
argument. Descriptor reuse and snapshot construction are not implemented.
The consumer must resolve the opaque ID and hold stable live file authority;
a plan does not invoke I/O, validate a user buffer or replace VFS/LSM checks.

Two native local runs each passed 16,380 synthetic checks, nine live Linux
pread/pwrite/fstat checks on O_RDONLY/O_WRONLY/O_RDWR files, and four compiled
mutation controls. The two reports match byte for byte. The live reference
validates descriptor access outcomes only, not generation or guest syscalls.
Full Linux remains HOLD. No existing source, workflow, gate or lock changes.
