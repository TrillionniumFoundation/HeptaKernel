# Independent Linux dirent64 reference observations

The root reviewer executed 60 actual x86-64 Linux `getdents64` calls: three in the preserved first attempt and 57 in the corrected complete campaign. This is a host Linux 6.18.64 reference, not HIA execution or an execution of the repository's pinned Linux 7.3.4.

The first attempt failed an incorrect oracle assumption: a count-zero `EINVAL` advanced the underlying directory position from zero to 853254792704469838. Its original script, complete three buffers, call records, failure document and returned execution output are retained. The next attempt records the backend's actual error position and checks that retrying still returns the complete directory. It does not relabel the failed attempt.

The final campaign covers 28 output capacities, 13 opaque-cookie resumes, shared OFD progress through duplicated descriptors, count-zero EOF, failure recovery, non-UTF-8 names, 255-byte names, directories, symlinks and FIFOs. Every call retains the full 8,256-byte buffer including guards; emitted-record padding must preserve the original 0xA5 bytes. All 57 final buffers are compared, including unwritten bytes. The complete directory has 13 records and 624 emitted bytes; `.` happens to be the last record and the final cookie is INT64_MAX. Neither order nor cookie arithmetic is assumed.

The complete pinned `fs/readdir.c` is retained as a GPL-2.0-only reference. Source review confirms 8-byte record alignment, the low-nibble d_type mask, exact name-plus-NUL writes with untouched padding, and propagation of filesystem-provided cookies. This source evidence and the different running host kernel are kept distinct.

No native HIA compile, native HIA call, guest execution, full getdents64 integration or full Linux acceptance is claimed by this reference package. The emitter's record index and last emitted cookie are not a general guarantee about filesystem f_pos changes on failure.

