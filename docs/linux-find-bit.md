# Linux LP64 bitmap search

Four concrete HIA exports implement the fixed Linux first/next set/clear bit family:
`_find_first_bit`, `_find_first_zero_bit`, `_find_next_bit`, `_find_next_zero_bit`.
The existing link-views compiler/profile is unchanged. The source consumes an
immutable readbuf and64-bit size/offset, returns u64, and has no imports or writes.
The native ABI adds the byte-length lane; it is not drop-in C interposition.

The full fixed-tree gap audit, complete upstream slices and word-reader reuse,
ABI/1,312-byte metadata prediction, and induction are included. The Linux unsigned
cursor overflow boundary is preserved and explicitly qualified in the proof.
No new finite-size source gate narrows the original input interface.

Actual local evidence: 2,228,224 exhaustive16 searches;5,960 boundary searches;
40,960 random searches;14 no-read guards;six high-u64 returning cases;eight negative
controls. One unchanged SMT stream on the measured local Z3 CAPI gave13 UNSAT
and8 SAT with all witnesses checked, exit0 and empty stderr. These are arithmetic
and source checks; the candidate HIA has not run.

The original43-file compiler recipe prepares two120s calls using the existing58c
producer and the original canonical ELF observer. The native C harness source
prepares4,152 rows and12 guard-page observations,16,620 calls. ROOT owns execution,
independent source admission, and ref updates. Native and object qualifications
remain null. This family does not close boot101, SMP or full-Linux acceptance.
