# Lowest-free native descriptor duplication (HOLD)

The prior bounded descriptor duplicate function takes an exact
caller-selected free index and expected destination generation. The
new additive HIA entry point selects the lowest free index at or above
a supplied minimum and publishes exactly one descriptor row on
success. It does not change the prior ABI.

The caller owns an exclusive, stable, disjoint request, reply and
table snapshot. The table is an integral number of 32-byte rows (up to
64) with little-endian generation, object ID, access mode and reserved
words. A vacant row has zero object ID and mode; live rows have a
nonzero object ID and mode 1 through 3. A zero reserved word is
required. The 24-byte request contains source descriptor number,
expected source generation and minimum candidate index as three
little-endian 64-bit words. The first 40 bytes of the reply contain
status, signed errno (in two's complement), selected descriptor,
new destination generation and shared object ID. A short output
returns status 1 and writes nothing. Invalid shape returns status 2
and writes only the reply header. Errno cases return status 0 with
zero result fields. The table is unchanged on every refusal.

After admitting the source, the scan validates each visited row and
stops at the first vacancy; it does not promise to validate rows
beyond that point. A minimum outside the table returns EINVAL and a
fully occupied suffix returns EMFILE. A stale or vacant source returns
EBADF. Native generation headroom is stricter than Linux: if the first
vacancy is at generation MAX−1 or MAX, the request returns EOVERFLOW
rather than bypassing the minimum eligible numeric descriptor or
creating a descriptor that could not subsequently be closed. At
generation MAX−2, duplication and the existing native close consume the
final two increments and leave a terminal vacant row.

Run with the pinned production HIA compiler:

    python3 -I -S -B tests/test_vfs_fd_duplicate_lowest.py /path/to/native-compiler build/fd-lowest-a

The test uses an independent snapshot oracle, unaligned canaries and
compiled controls. It separately compares exact numeric allocation,
reuse, error codes and ordinary Linux OFD cursor sharing via real
F_DUPFD in a bounded descriptor range with a temporary per-process
RLIMIT_NOFILE. Real native lifecycle close/reissue runs on successive
output bytes; Linux cursor and close-on-exec observations do not imply
a guest cursor or close-on-exec implementation in this lane.

This is a serialized table operation, not Linux's FD allocator,
fcntl syscall dispatch, F_DUPFD_CLOEXEC, cross-task publication,
open-file-description reclamation, an SMP result or full Linux
acceptance. No whole-project gate is relaxed.
