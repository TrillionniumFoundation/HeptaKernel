# Open-description identity in the default native VFS router

The default HIA VFS router now dispatches fcntl command 1027 to the separately
qualified [F_DUPFD_QUERY provider](native-vfs-dupfd-query.md). The query executes
within the same native composition as open, dup, descriptor replacement,
close, shared-status changes, seek, truncate and resident read/write paths.
Full Linux acceptance remains **HOLD**.

## Runtime boundary

The exported entry keeps its three disjoint roots of exactly
224 / 4,192 / 9,024 bytes and its full u64 syscall result. It normalizes only
saved syscall-number bytes 4–7. For syscall 72, it uses the low 32 bits of the
command to distinguish status commands 3/4, description query 1027, and the
retained fcntl/duplicate provider.

The query route borrows request bytes [0,128), reply bytes [4096,4192), and
canonical-state bytes [0,8992). It ends all loans before reading the reply
through the arena root. The 32-byte executable pin remains outside the
provider's view. The namespace suffix and entire user page remain unchanged.
All 9,024 state bytes are compared unchanged for this route, including opaque,
nonzero and malformed pin tails that the query does not interpret.

The provider compares validated OFD references. A dup alias returns one;
independent descriptions of the same inode return zero. Closing and reusing
a descriptor changes its current identity without exposing the old one.
The query works at maximum descriptor, OFD and inode generation values
because it publishes no state. The mixed history also checks identity after
dup2/dup3 and after ordinary close/open reuse.

The native host composition contains **12 objects, 23 ABI records and
11 call relocations**. Every provider body is unchanged from its standalone
qualification. Sealed memfd snapshots bind the prelink gate, inspector and
linker to the exact compiled object bytes. Complete relocated and loaded
text is checked before execution and again after the campaign.

## Executed host qualification

Both original attempts and all their source snapshots, objects, linked files,
logs and observations are retained in
[the evidence directory](../validation/native-linux-vfs-dupfd-query-20261208/README.md).

| Observation in the final run | Count |
| --- | ---: |
| Directed comparisons of complete roots against separate Core providers | 3,993 |
| Directed cases also checked by independent object/byte models | 3,755 |
| Persistent mixed calls at the same three real addresses | 275 |
| Actual Linux calls in one process with the same eight-FD limit | 275 |
| Additional Linux descriptor/cursor probes | 4,400 |
| Exact start/end protected-memory calls | 58 |
| Inaccessible malformed-shape calls | 12 |
| Unsupported calls with inaccessible arena and state | 3 |
| Normally returning compiled incorrect routers detected | 29 |
| Invalid-loan programs rejected by the compiler | 5 |
| Guest executions in this host campaign | 0 |

The new directed subsets contain 242 identity/register cases, 48
maximum-generation and unread-pin cases, and 17 corrupted-graph/pin cases.
These are included in the directed total. All six external canaries and
every byte of every root are compared. The new route controls detect omitting
the command, passing the pin into the provider, returning transport status
instead of the query result, and overlapping the reply with the user page.
The preceding 25 returning controls and five compiler-refusal checks remain.

The Linux differential history runs on host kernel **6.18.64**. Existing
dense seek limits remain explicit: this mixed history can create sparse files,
so its Linux comparison uses seek origins SET/CUR/END and invalid origin 5.
Standalone dense-file DATA/HOLE qualification remains separate.

The first run passed its production comparisons, guards and Linux history,
then failed because the controls harness still asserted ten retained provider
objects. Adding this provider requires exactly eleven retained objects plus
the router. The second run updates that exact assertion and passes all
controls. Both native production sources and outputs are identical across
the two attempts. The first report remains FAIL; its repeated checks add no
new qualification counts.

| Artifact | SHA-256 |
| --- | --- |
| Router source | d145ad118c5ff06c21cd3871d08c45a4dfd2b6491774658810c272c6f966950e |
| Router object | 5c8cb5cee4759fc5060e9d407209c713e492270350aa14312815065dcf50d2b0 |
| Complete loaded composition text | 6478de1467f519b9a41faf5ce1c3fc32902374186c16d3a8582533186de345c9 |
| Host shared object | d301d9880b6f1cf183caf27f8defb2ac8299320d544d0fab9b969677bc9ffe27 |

## Reproduce

    make test-linux-vfs-dispatch \
      HEPTA_COMPILER=/path/to/core/native-compiler \
      HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
      HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/link-subviews-compiler \
      NATIVE_LINUX_VFS_DISPATCH_HOST_OUTPUT=/path/to/fresh-output

The existing required checked-subviews workflow executes this host campaign
after the standalone provider checks. Local qualification does not establish
remote CI completion. O_PATH, concurrent descriptor lifetimes, process-owned
tables, general faultable user access and remaining Linux obligations are
outside this increment.
