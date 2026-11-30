# Persistent descriptor reuse with positional RAM-file I/O (HOLD)

Parent: ce2825b1ac59a721440669c488c953fcb62ad4f0 (#348).
This qualification uses the unchanged native FD lifecycle, route and RAM-file
pread/pwrite objects together. The serialized fixture keeps one native FD
table and two separate mutable native RAM-file states across actual Linux
open/close/reopen cycles on the same descriptor number. A trusted fixture
binds the actual admitted opaque object ID to a backing state; descriptor
and backing generations remain distinct. No existing source or tests change.

Four seeds, 384 installations and 384 closes, 1,024 reads and 1,024 writes,
1,528 stale-cookie, 1,024 mode and 1,536 closed-slot denials per run. Both
native states, file sizes/content, cursor and guards are verified throughout;
denials do not invoke the data function. Three separately compiled native
mutants (stale route, lifecycle generation, positional write offset) fail
the independent oracle. Two final desktop runs have identical reports
(SHA256 1f3e5bdea6b226790f32a80583646b1dff3e63193c83f4c6da7a58f191d2f72d).
Earlier two reports are identical too. The final adapter selects backing
from the actual checked native route result. Hosted qualification remains
separate.

This is bounded serialized host composition with trusted binding, not
guest open/close syscall implementation, reference counting, concurrent FD
authority, general copy-to-user, or complete Linux VFS acceptance.
