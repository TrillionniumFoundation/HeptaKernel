# Saved ordinary32 gate data-checker source packet

The proposed checker is SOURCE ONLY. The actual gate.o/gate.so ELF profile
has not been observed, parsed, loaded or invoked by this packet.

The checker binds both original whole file hashes, complete shared/object text,
load mappings, NX stack, symbols, complete dynamic descriptors and both symbol
hash formats. Dependencies, initialization/finalization, runtime relocations,
IFUNC/TLS, text relocations, ambiguous mappings and unknown tags are rejected.
A successful data result remains separate from native32 graph admission.

policy-data-controls.json contains actual independent JavaScript data results:
17 source/identity relations,8 accepted controls and52 rejected controls.
No Python, original ELF member, archive, native loader or gate was executed.
The controls are synthetic policy/hash data, not an actual binary result.

hash-binding-change.diff and the current source recover the initial source
exactly.17 functions stayed byte-identical; parse_elf and check_hash_tables
were strengthened. The independent peer review is delivered separately.

A future consumer must observe successful checker termination and full stderr,
reject gate-inspection-failure.json, preserve whole input/copy custody, and
bind loaded whole text plus every function address in a separate finite worker
before its single new f0 call. Marker absence alone is insufficient.
