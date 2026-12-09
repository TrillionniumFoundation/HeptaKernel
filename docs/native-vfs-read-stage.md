# Native read staging and copied-prefix commit

Two new native entries extend read admission into resident data staging and
partial-transfer publication. `vfs_read_stage` copies admitted file bytes into
a private stage without advancing a cursor. `vfs_read_commit` accepts the
number of bytes actually copied to the user and advances the shared OFD cursor
by that amount. Every positive commit increments that OFD's generation once;
neither entry changes inode data, size, generation, descriptor slots or the
execution pin.

The independently qualified [read preflight](native-vfs-read-preflight.md) and
sequential owner are unchanged. The existing unified router is unchanged.
These entries use a general numerical user-address contract. They do not
implement the external user copier or a destination-store page-fault fixup.
Full Linux acceptance remains **HOLD**.

## Contract

```text
vfs_read_stage(request: readbuf, stage: mutbuf, state: mutbuf) -> u64
vfs_read_commit(request: mutbuf, stage: mutbuf, state: mutbuf) -> u64
```

Both entries require exactly **136 / 4096 / 9024 bytes**, respectively. All
three buffers must be resident, disjoint and exclusively owned for the call.
The authoritative file graph must remain stable throughout stage, external
copy and commit. This is a sequential contract: there is no transaction token,
locking or concurrent-mutation detection.

The request contains saved128 followed by a little-endian 64-bit copied count
at offset 128. The saved registers contain low32 syscall number 0, low32 file
descriptor, user destination address and original requested count. All other
request bytes remain unchanged. Stage does not read the copied-count suffix;
commit reads it only after admission succeeds.

The numerical user range is the preflight's existing 48-bit profile:
`address <= 2^47 - 4096` and `count <= 2^47 - 4096 - address`, with maximum
requested count 4096. The destination may be anywhere in that range; it need
not be in the older owner's fixed `0x600000` window. These two entries never
dereference that address. The copier is responsible for actual user access
and for accurately reporting the successfully copied prefix.

### Stage

Stage checks every root length before any payload access, then calls the
unchanged read preflight. This preserves its number, descriptor, permission,
numerical bound, count bound, canonical graph, execution pin, active-writer,
cursor headroom, EOF and generation-headroom ordering.

On a positive admitted result `n`, stage copies the current file bytes into
`stage[0:n]` and preserves the rest of the stage. It returns `n`. On zero or
negative results, it preserves the entire stage. It always preserves the
complete request and authoritative state, including cursor and generation.

The copy and address helpers are complete, byte-identical bodies selected from
the qualified sequential owner. The existing `io_copy` receives `write=false`
and resident stage offset 0. The native memory guards execute positive stages
with the entire request and state physically read-only.

### Commit

Commit repeats the original admission against the original request before
reading the copied count. Its result rules are:

| Admission and copy result | Returned result | Authoritative state |
| --- | --- | --- |
| Admission error | Original negative errno | Unchanged |
| `copied > admitted` | `-EIO` | Unchanged |
| `admitted == 0`, `copied == 0` | 0 | Unchanged |
| `admitted > 0`, `copied == 0` | `-EFAULT` | Unchanged |
| `0 < copied <= admitted` | `copied` | Selected OFD cursor advances by `copied`; its generation increments once |

For a positive commit, the entry saves the exact syscall-number, address and
count words, temporarily substitutes read number 0, resident-window base
`0x600000` and the copied count, and borrows saved128 into the unchanged native
sequential owner. It restores all three original words before returning and
sign-extends the owner's 32-bit result to the public 64-bit result.

The owner recopies exactly the committed prefix from the stable file into the
resident stage before publication. After a valid stage this is byte-idempotent,
but it is still a store: the stage must remain writable. The external user
destination is not accessed during commit. No inode bytes or generation are
published by a read. The generation policy remains the original bounded owner
policy, including its `-EIO` when a positive read would exhaust OFD headroom.

The normal sequence is therefore: call stage; stop on admission error or EOF;
copy its admitted prefix to the requested user address with a qualified
fault-aware copier; record the actual copied count; call commit. An initial
copy fault yields `-EFAULT` with unchanged file state, and a positive partial
copy yields its byte count and the corresponding cursor advance.

## Native composition and independent qualification

The bundle contains four separately compiled native objects: unchanged read
preflight, unchanged sequential owner, stage and commit. The fixed view and
subview compilers each produce identical outputs in two invocations with an
empty PATH. The native prelink gate admits **four objects, seven ABI records
and three relocations**. Linking consumes the same sealed object bytes admitted
by the gate. The test checks the complete loaded linked text before and after
execution.

| Identity | SHA-256 |
| --- | --- |
| Stage source | `d8ba31821006997f85b1801711d93761925fc8b88e6301958d8754df33e80f38` |
| Stage object | `b3203e1600106f75553e2b94fa92964f622e646c1005f353c99ca8fad64967cb` |
| Commit source | `cfa1f2746c45895f82593aa6c299d7e994d2c0307b96010c6d5d1b5f86bcbad5` |
| Commit object | `35d686ffd2c4155b7b463f0c3eb6877ae01e375eef7d79164d820f04deff66c1` |
| Complete linked text | `12a55a4276826e7bd34507527a570a078e836f38c41d7c631621377b3a1792d6` |
| Linked host object | `e309ef16720349d57e45403c28c77ff67471fec632350a926e338ba381425af0` |

The independent oracle decodes the complete byte graph and performs unbounded
integer arithmetic. It compares every request, stage and state byte and all
six surrounding canaries. The directed campaign includes all retained read
admission cases, copied-zero and overcopy refusals, EOF, all root shapes,
generation exhaustion, shared aliases, nonidentity descriptor/OFD/inode
placements, active execution pins, and sequences of partial reads and retries.

Actual Linux comparisons use a separate regular file with matching bytes and
a destination spanning a writable prefix followed by a protected page. Linux
performs its own `read`; its observed copied count is supplied to the native
commit. The test compares every destination byte, native staged bytes, both
Linux alias cursors and the complete native state. Both inaccessible and
read-only fault pages are exercised. This supplies an actual Linux reference
for partial-fault results and publication; it does not establish native
destination-store recovery or guest execution.

The complete campaign and byte-verifiable archive are retained under
[validation/native-vfs-read-stage-20261209](../validation/native-vfs-read-stage-20261209/).

| Observation | Count |
| --- | ---: |
| Independent native stage calls | 2,055 |
| Independent native commit calls | 6,419 |
| Positive partial commits within the directed campaign | 350 |
| Actual Linux read comparisons | 2,304 |
| Actual Linux positive partial reads after a protected-page boundary | 64 |
| Actual Linux initial-fault results | 120 |
| Native protected-memory calls | 92 |
| Normally returning compiled incorrect variants detected | 14 |
| Native guest executions | 0 |

The controls detect reversed staging, wrong stage offset, cursor publication
during stage, advancing by the admitted rather than copied count, publication
after copied-zero, overcopy acceptance, failure to restore each modified
request word, omission of resident address normalization, zero-extended errno,
inode mutation during a read, an extra copied byte, and bypassed numerical
admission. Each incorrect object compiles, passes native link admission and
returns normally before its result or complete storage differs from the
oracle.

## Reproduction

The standalone command avoids depending on central Makefile integration:

```sh
python3 -I -S -B tests/test_x86_vfs_read_stage.py \
  --core-compiler /path/to/core/native-compiler \
  --views-compiler-dir /path/to/link-views-compiler \
  --compiler-dir /path/to/link-subviews-compiler \
  --output /path/to/fresh-output
```

`tools/vfs_read_stage.mk` supplies the optional `test-vfs-read-stage` target
when included by the main build. The fresh output directory retains source
snapshots, both outputs of each compilation, sealed-link evidence, complete
directed observations, complete Linux observations, protected-memory worker
receipts and every compiled incorrect control. Native user-store recovery and
whole-kernel integration remain separate requirements.
