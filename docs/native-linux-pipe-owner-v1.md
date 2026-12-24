# Native HIA bounded FIFO owner, v1

This owner consumes the existing [native pipe readiness snapshot](native-linux-pipe-poll-snapshot-v1.md)
through an actual linked call from HIA; it does not substitute a
host-computed mask. The original snapshot ELF text is byte-identical inside
the combined linked object and the owner object has one PLT32 import
relocation to that exact export.

The owner is a new isolated one-pipe contract, not a modification to the
default VFS graph. Its eight file rows retain the existing lifecycle
row's `generation, object, mode, reserved` prefix and add the file's
specific `f_pipe` generation. File rows are independent open file
descriptions; they do not yet represent dup aliases. The four-byte
Linux ring counters are encoded as little-endian u64 words with
width admission. The ring itself contains four complete 4,096-byte page
buffers, not hashes or tokens. The complete state is 16,768 bytes.

## Owner and transaction boundaries

The [ABI](../compatibility/native-linux-pipe-owner-v1-abi.json) specifies
the fixed roots, little-endian fields and the owner-epoch and slot-generation
checks. Initialization refuses a nonzero owner. Each operation validates
the complete header, exact open-file row identities and modes, reader/writer
count consistency, modulo-2^32 occupancy at most four, and all vacant
page bytes zero before publishing anything. File and owner generation
overflow refuses without publication; stale epoch and slot identity refuse
without changing owner or reply. A successful nonmutating EOF leaves
the owner epoch unchanged.

Read-only nonblocking FIFO open without a writer captures the current
writer generation to suppress HUP until a writer has been seen. Writer-only
open without a reader returns ENXIO. Read/write open counts one reader and
one writer. Every successful writer open increments the original unsigned
writer counter with modulo-2^32 arithmetic. Close decrements the correct
counts; the last close clears every ring page and reinitializes the ring
and writer counter, but retains private slot generations and increments
the owner epoch to avoid stale reuse.

The full-page write operation copies exactly 4,096 actual payload bytes
into the admitted ring slot; full ring is EAGAIN and no readers is
EPIPE, in that order of precedence after access-mode validation.
The full-page read operation copies the complete queued page to the
reply, clears the vacated page and advances the tail. Empty with
writers is EAGAIN; empty without writers is EOF. Only these captured
full-page operations are represented; arbitrary partial byte requests
have no accepted wire shape and are not a statement about Linux partial
read/write semantics. The actual Linux source binds PIPE_BUF=4,096, and
the host tests verify the negotiated FIFO capacity and PIPE_BUF before
using the fixed-page model.

For poll, the owner validates the exact slot token and epoch, then
constructs the native snapshot in a separate 80-byte output view. The
unchanged first object calculates the occupancy and mask in its
16-byte reply tail; the owner root is read-only. The epoch is a new
private serialized owner admission, not a Linux UAPI field.

## Evidence

The [source lock](../compatibility/native-linux-pipe-owner-v1-source-lock.json)
chains the unchanged seven-file snapshot source lock and three additional
pinned Linux UAPI files. The original complete `fifo_open`,
`pipe_release` and `put_pipe_info` bodies are extracted without body edits
and compiled at GCC -O0 and -O2 with a sampled nonblocking FIFO shim.
Allocation initialization and actual lock/wakeup side effects are modeled
by explicit stubs; this is not execution of an upstream kernel.

The [Dot receipt](../validation/native-linux-pipe-owner-v1-20261224/receipt.json)
binds:
* two byte-identical fresh owner objects and the exact original snapshot;
* 779 native state transitions, including 409 successful and 370 refused,
  and 741 poll calls of which 543 traverse the actual linked snapshot;
* independent full owner/reply byte model, pinned original lifecycle
  count/generation comparisons at -O0/-O2, and ring and writer-counter
  wrap, stale generations, and terminal overflow controls;
* 325 guard/refusal calls and two actual protected-view positive calls;
  all six separately compiled semantic mutants detected;
* 424 host FIFO events, 208 true host poll comparisons and 104
  successful full-page transfers with payload readback; the host is
  Linux 6.18.64, separate from the pinned Linux 7.3.4 C extraction;
* complete linked standalone stack requirements: INIT 10,192; STEP
  42,640; POLL 24,784 bytes against the unchanged 65,536-byte policy.

The independent saved transcript replay examines the original recorded
FIFO open, close, write, read and poll sequence and reconstructs its
file-generation, occupancy, readiness and FIFO payload-digest order. It
performs no additional host or native calls.

Run:

```sh
make -f tools/linux_pipe_owner_v1.mk test-native-linux-pipe-owner \
  PIPE_OWNER_COMPILER=/path/to/qualified/disjoint/compiler-rebuilt-2 \
  PIPE_OWNER_OUTPUT=build/native-linux-pipe-owner-v1
```

The dedicated hosted workflow retains the actual compiled objects,
original C extraction, mutants and observed transcript.

## Still open

No default guest descriptor route, pipe2 syscall, user memory copy,
dup/shared OFD lifetime, partial-byte storage, packet mode, resize,
blocking/wait queue, SIGPIPE delivery, concurrency, cross-process
ownership, hardware/interrupt, or whole Linux behavior is claimed here.
The owner only returns EPIPE; user-visible SIGPIPE production is not
implemented. Actual host FIFO lifecycle is a comparison oracle, not
proof of guest integration. The next integration should connect these
rows to the actual native default descriptor/OFD lifetime and user-copy
route without allowing an unverified raw caller to overwrite the
owner; prove stale close/dup, output publication and rollback through the
real process entry before advancing the default coverage. Whole Linux
acceptance and whole HIA rewrite remain HOLD.
