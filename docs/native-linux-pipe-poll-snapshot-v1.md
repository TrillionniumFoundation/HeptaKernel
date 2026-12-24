# Native HIA Linux pipe readiness snapshot, v1

The [source lock](../compatibility/native-linux-pipe-poll-v1-source-lock.json)
binds seven complete upstream source files to Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` by Git blob OID, byte count
and SHA-256. The original `pipe_poll`, `pipe_occupancy`, `pipe_empty`
and `pipe_full` bodies are extracted without body edits and compiled at
GCC -O0 and -O2 with a bounded sampled x86-64 LP64 type shim. The shim
does not implement the wait queue, wakeups or descriptor registration.

## ABI and semantics

The ordinary HIA export `native_linux_pipe_poll_snapshot_v1(readbuf,mutbuf)`
reads the exact 64-byte snapshot and writes a 16-byte reply. See the
[machine ABI](../compatibility/native-linux-pipe-poll-snapshot-v1-abi.json).
Both views must be disjoint typed views. Seven fields (head, tail, max
usage, reader/writer counts, writer generation and file mode) are
unsigned 32-bit values encoded as little-endian u64 words. The file's
`f_pipe` generation is a full u64, matching the pinned `struct file`;
it must not be truncated to the pipe's 32-bit writer counter.

* Occupancy is the modulo-2^32 difference of head and tail; empty and
  full decisions follow the original Linux helpers, including zero
  limit, wrap, and equality. This is a captured arithmetic contract, not
  validation that a supplied ring is physically installed or owned.
* On a read-capable file, nonempty occupancy contributes
  `POLLIN|POLLRDNORM`. No writers and unequal `f_pipe`/writer generation
  contributes `POLLHUP`, independently of buffered data.
* On a write-capable file, occupancy strictly below the limit contributes
  `POLLOUT|POLLWRNORM`. No readers contributes `POLLERR`, independently
  of available capacity. Mode bits outside FMODE_READ/FMODE_WRITE do not
  change these decisions.
* Wrong extents or nonrepresentable unsigned 32-bit fields return
  the u64 representation of -EINVAL and leave the output untouched.
  No write is performed until both shape and width checks pass.

## Actual execution

The [Dot receipt](../validation/native-linux-pipe-poll-v1-20261224/receipt.json)
records native x86-64 machine execution with the exact locked disjoint
compiler, two byte-identical cold subject objects, no imports/relocations,
one ordinary typed ABI record, and a complete stand-alone linked stack
analysis (13,120 bytes including the unchanged 3x/4,096-byte reserve
against 65,536 bytes).

The same gate matched the exact pinned source extraction compiled
at two optimization levels and an independent integer Python oracle
on 11,596 captured snapshots. It exercised each of eight alignments,
280 malformed extents, 112 out-of-width cases, six actual protected-page
calls (read-only inputs and inaccessible page boundaries) and six
separately compiled semantic mutants.

The live user-interface tests use the actual Dot Linux 6.18.64 host
`pipe2`, FIFO opens, `poll`, writes, reads and closes. The observed ring
capacity is queried with F_GETPIPE_SZ, and full-page writes/readbacks
constrain occupancy in the test; no private kernel memory is read.
The 560 poll observations include filled and partially drained pipes
(one byte does not release an occupied slot), buffered data after the
last writer closes, last-reader EPIPE and ERR with empty/full rings,
two FIFO reader file generations, and read/write FIFO handles.
The actual host observations qualify this interface only, separately
from the Linux 7.3.4 source-level oracle; the host is not a booted
Linux 7.3.4 qualification.

Run the ordinary entry point with a qualified compiler:

```sh
make -f tools/linux_pipe_poll_snapshot_v1.mk test-native-linux-pipe-poll-snapshot \
  PIPE_POLL_COMPILER=/path/to/qualified/disjoint/compiler-rebuilt-2 \
  PIPE_POLL_OUTPUT=build/native-linux-pipe-poll-v1
```

The dedicated workflow restores the existing qualified compiler capsule
and retains exact native objects, oracle extraction, mutants and poll
observations. No CI is reported as passed before its actual run.

## Open integration

This bounded native readiness calculation consumes one serialized,
already captured snapshot. It does not implement `pipe_poll`'s
poll-table registration order, pseudo-edge-trigger mode, wakeups,
concurrent producer/consumer visibility, ring/page ownership, process
or descriptor lifetime, or a guest syscall. The next integration must
capture real owned pipe state, transition reader/writer generations and
ring occupancy under its owner contract, invoke this native readiness
calculation through the process's actual descriptor route, and verify
publication and rollback before crediting that route. Whole Linux and
whole HIA kernel acceptance remain HOLD.
