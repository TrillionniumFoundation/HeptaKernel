# Scoped native IPv6 TCP transcript-bound negotiation record (HOLD)

Exact parent #417 924a09092c8484f9d95b5c77e9741023d804d0b0.
The new native export takes the same SYN and SYN-ACK as #417 and an
exclusive, disjoint, exactly 48-byte mutable state record. It refuses
any nonzero initial byte before parsing; then runs the entire existing
native transcript gate with its function bodies unchanged. Only after
admission does it materialize the record. It writes no packet bytes and
all ordinary refusals leave the state unchanged.

Record layout (big-endian sequence numbers):
* bytes 0–35: initiating address, responding address, initiating port,
  responding port, all copied from the validated SYN tuple;
* bytes 36–39: initiating ISN + 1, modulo 2^32;
* bytes 40–43: responding ISN + 1, modulo 2^32;
* bytes 44–45: initiating and responding directional receive scales;
* byte 46: 1 if both offers were observed, 0 if scaling is disabled;
* byte 47: initialized marker 1.

The return is 48 on initialization and 0xffffffff on refusal. A disabled
scale and two negotiated zero scales remain distinguishable. A same or
different transcript cannot initialize an already populated record, and
the state is not modified by refusal. There is no native clearing or
reinitialization path in this export. This is a sequential zero-to-record
transition, not atomic multiword publication, persistence, a verified
live connection or full TCP handshake (final ACK not processed).
Caller-owned buffers must remain stable and disjoint during the call.
The record is not yet carried by the live receive/send state and is
not yet consumed by the outgoing ACK serializer.

Two matching local native reports: 634 accepted (292 with both offers),
647 refused, 192 actual protected-page probes, seven compiled mutants.
All 48 nonzero-byte initial states, all 36 reverse-tuple mismatches,
same/different transcript reinitialization, both sequence wraps,
negotiated-zero versus disabled, and independent #417 scalar results
are checked. Parent report reproduced exactly. Both empty-PATH builds
agree and only f0 is exported.

Compiler SHA256 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Source/object/text SHA256:
69b733b130a933833ee09529f91bdf66de1b374943bf858c60b1851de9fbae24 /
6a853c5c025ff9ee1f1fe39c9235b313c3d31130924e610d52ce4953eaa8c801 /
44fe99dc426d95cb84fdbeeacae157b981f2d03809e4f4e4c8d3b34cd0d38849.

Independent CI and original artifact verification pending. All inherited
sources, tests, workflows, production lock, original 17 HOLD gates,
422 syscall obligations, budgets and historical failures remain.
