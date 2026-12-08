# Native open-description identity queries

The HIA source in src/x86_vfs_dupfd_query_syscalls.hepta implements the bounded
resident-graph part of Linux fcntl(F_DUPFD_QUERY). It returns one when two live
descriptors refer to the same open-file description, zero when they refer to
distinct descriptions, and -EBADF when either selected descriptor is absent.
Independent opens of the same inode remain distinct. Descriptor numbers,
access modes, file contents, equal cursors and equal generations do not
substitute for open-description identity.

This is a query: no canonical state byte is published or changed. It consumes
no FD, OFD or inode generation, including at the maximum generation value.
An already prepared I/O transaction remains valid across the query. Full
Linux acceptance remains **HOLD**.

## Source and ABI

The semantic reference is the exact locked Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
[fs/fcntl.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/fcntl.c)
implements f_dupfd_query by comparing the two struct file identities, after
the argument has been converted to int.
[include/uapi/linux/fcntl.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/fcntl.h)
assigns command 1027. The native owner expresses that identity through the
existing validated canonical OFD references.

The standalone Core entry is
vfs_dupfd_query_syscalls(readbuf,mutbuf,mutbuf)->u32.
The three views must be resident, disjoint and exactly:

| View | Bytes | Meaning |
| --- | ---: | --- |
| Request | 128 | Immutable saved x86-64 registers |
| Reply | 96 | Full 64-bit signed result followed by 88 zero bytes |
| State | 8,992 | Existing canonical FD, sidecar, OFD and two-inode graph |

The function's u32 result is transport status: zero means the reply is
available; one rejects a malformed view shape without touching any payload.
The public syscall result is the reply's complete 64-bit word.
The saved syscall number must equal 72 in this standalone provider. Command,
primary FD and secondary FD are each decoded from their low 32 bits.
Unrelated saved registers are ignored.

Admission follows the retained owner's policy: exact lengths, syscall number,
selected command, primary FD extent and row validity, live primary FD,
complete graph validity, secondary FD extent and liveness, identity result.
Wrong syscall numbers return -ENOSYS; unsupported provider commands return
-EOPNOTSUPP before FD lookup. A malformed canonical graph returns -EIO
before secondary-FD errors. These internal-state and unsupported-command
policies describe this bounded provider; they do not claim every
Linux fcntl command's error precedence.

The entire state is read-only in behavior, even though its borrowed ABI type
remains mutbuf for compatibility with the retained Core graph helpers.
The protected-memory campaign executes both success and error cases with the
complete state mapped read-only. The executable pin is outside the
8,992-byte provider view.

Fourteen helper bodies are retained from the original scalar owner with only
private function names changed. tests/vfs_dupfd_query_support.py reconstructs
and compares that suffix byte for byte. The new closure has 15 functions and
59 blocks. The locked compiler produces the source twice under an empty
PATH; object bytes, linked text and complete loaded text must match.

## Executed standalone qualification

The final campaign and its preceding failed harness attempt are retained in
[validation/native-vfs-dupfd-query-20261208](../validation/native-vfs-dupfd-query-20261208/).

| Observation | Count |
| --- | ---: |
| Directed complete request/reply/state comparisons | 2,859 |
| Persistent queries mixed with retained native lifecycle operations | 215 |
| Prepared native I/O transactions unchanged by intervening queries | 16 |
| Actual Linux F_DUPFD_QUERY comparisons | 1,296 |
| Additional actual Linux cursor/status/descriptor-flag probes | 46,656 |
| Protected-memory calls, including exact start/end guards | 40 |
| Normally returning compiled incorrect implementations detected | 12 |
| Guest executions in this standalone campaign | 0 |

The directed cases cover nonidentity FD/OFD placement, aliasing, independently
opened descriptions of the same inode, access modes, append flags, low-32-bit
register conversion, all descriptor positions, close/reuse histories,
malformed graphs and generation limits. Every call compares the complete
state and reply; external canaries and the request are also checked.

The actual Linux campaign uses two private memfd-backed files, independent
opens and true dup aliases. It compares every selected descriptor pair before
and after closing and reusing descriptors, with high bits varied independently
in the primary FD, secondary FD and command. File contents, shared offsets,
status flags and descriptor flags remain unchanged. The executing host kernel
is **6.18.64**; this campaign does not boot the pinned Linux 7.3.4 source.

The controls include comparing inode identity instead of OFD identity, using
full-width FD or command values, the wrong argument register, accepting a
closed target, omitting graph validation, changing EBADF, writing the state
tail, and leaving nonzero reply-tail bytes. Each counted control compiles and
returns normally before its result or complete-state mismatch is detected.

The first campaign completed the production checks but failed while compiling
the inode-identity control because that test mutation reused block-argument
names. The second campaign corrects the mutation's names and passes all twelve
controls. The production HIA source is identical in both runs. The first
report remains **FAIL** and contributes no additional qualification count.

| Artifact | SHA-256 |
| --- | --- |
| HIA source | 98add7678ba6bdeef82a31c14f997867012f391397bcfe05a01eb1af244e525d |
| Core object | 4d7e573e7e2677c14b4afd97b6505f5d3a9a90c46eedfa35d0fb8d76a8801660 |
| Complete native text, 15,888 bytes | 842520ec399a7b4ecc7b83012515abdeda55ef6c4661931bdda89bb89cdebfe1 |
| Host shared object | 177923bffe8876e29d2532b9b5f6645dc0c3dfa26917dbce56c681c6e72e84a1 |

## Reproduce

    make test-vfs-dupfd-query-syscalls \
      HEPTA_COMPILER=/absolute/path/to/pinned/native-compiler \
      NATIVE_VFS_DUPFD_QUERY_OUTPUT=/path/to/fresh-output

The checked-subviews workflow requires this standalone target and retains its
output separately. Concurrent descriptor replacement, O_PATH descriptors,
process ownership and general Linux fcntl semantics remain open. No full
acceptance gate or source-family obligation is promoted by this increment.
