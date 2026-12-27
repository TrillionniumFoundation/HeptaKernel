# Four direct BE supplied timeval pair conversion APIs

Select original exact LP64 native and compat32 get/put value profiles.
The source author derives the existing validation, sign/cast, multiplication
and signed truncating division bodies unchanged. Only the two ordinary byte
transport helpers are specialized to traverse significance big-endian.
This preserves the original validation ordering and zero-write rejection,
including negative seconds, microseconds >= 1000000, signed division
toward zero, and narrow field bit patterns. These are copied numerical
values only, never a call to set/read a live clock or timer.

Real SPARC64 BE original C O0/O2/expected-byte negative, two exact old LE
HIA reference providers, independent mathematical model and two actual new
cold providers agree for 1172 records per provider. 48 no-write length
guards, three independently compiled mutants (wrong read endian, wrong
microsecond gate, wrong division constant). Two final independent complete
replays after pinning the additional reused test helper yield identical
receipts. The preceding actual run/source lock preserved separately. No
physical SPARC HIA claimed. 133 independently qualified, 129 joint;
historical full79 remains, full current133 HOLD.
