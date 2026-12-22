# Typed ext2 directory fstat owner v1

The versioned ordinary directory owner implements operation 5 for a validated
typed directory descriptor. It reads metadata from the retained immutable ext2
image and publishes the 144-byte Linux x86-64 stat prefix. This extends the
existing directory descriptor component while retaining its three exports,
two imports, canonical descriptor authority and exact buffer shapes.

The [HIA source](../src/ext2_dir_fd_stat_owner_v1.hepta),
[ABI](../compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json) and
[author](../tools/author_ext2_dir_fd_stat_owner_v1.py) are the implementation
contract. Default runtime adoption is a separate integration step.

## Operation and ownership contract

The public names remain `native_ext2_dir_fd_init`,
`native_ext2_dir_fd_open` and `native_ext2_dir_fd_dispatch`. The arguments
are `image:readbuf, context:mutbuf, output:mutbuf`, using the original
Disjoint profile and parameter codes `[6,7,7]`. The context is exactly
1,336,192 bytes; the output root is exactly 4,096 bytes.

Dispatch preserves the original shape, complete canonical/mirror/typed-binding
and descriptor validation order. After this admission, a typed directory
operation 5 validates the original superblock, group and inode profile,
requires a live directory and checks that its size equals the retained typed
binding. The supported directory size is positive, at most 1 MiB, aligned to
the actual filesystem block size and within the declared volume. The original
1,024-, 2,048- and 4,096-byte ext2 block profiles remain in force.

All metadata reads and checks finish before publication. Success changes only
output bytes `[0,144)`; the remaining 3,952 bytes, the complete context and the
complete image are preserved. Refusals preserve every output byte. Stat does
not advance the directory cursor or generation. Typed regular entries retain
the original `EOPNOTSUPP` behavior in this component and do not inspect the
image on that branch.

The fixed resident metadata policy is:

| Stat information | Policy |
| --- | --- |
| Inode, mode and link count | Actual admitted ext2 inode number, complete 16-bit mode and link count |
| UID and GID | Low and high 16-bit inode fields combined; initial identity namespace and UID32 enabled |
| Invalid UID/GID | Raw `UINT32_MAX` maps to fixed overflow ID 65534 |
| Size and block size | Actual validated directory size and filesystem block size |
| Block count | Raw `i_blocks`, in 512-byte units |
| Times | Signed 32-bit inode seconds extended to 64 bits; nanoseconds zero |
| Device fields | Explicit resident `st_dev=1`, `st_rdev=0` |
| Padding | All ABI padding and unused words zero |

Metadata validation does not map directory data blocks. An admitted inode can
therefore return stat metadata even when a separate directory-data traversal
would reject a hole, invalid block pointer or malformed record. These are
explicit test cases.

The [independent reference evidence](../validation/native-ext2-dir-fd-stat-owner-v1-20261222/reference-r1/README.md)
retains all eight complete official Linux files actually inspected at
`gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The principal references are
[ext2 inode loading](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/ext2/inode.c),
[generic stat publication](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/stat.c)
and the [x86 stat layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/stat.h).
The bounded image admission and fixed resident identity policy are stated
separately from those field semantics.

## Source derivation and ordinary object graph

Of the original owner's 112 complete functions, 111 remain byte-identical.
The dispatcher changes one branch edge and adds three routing blocks; its
checked inverse restores the complete original function. Eight complete
linearizer metadata helpers are reused by declaration/call-name changes only.
The resulting source contains 121 functions. Thirteen source, inverse and
rejection controls verify this derivation.

The [five-object build](../validation/ext2-dir-fd-stat-owner-v1-20261222/objects-r1/README.md)
uses the new owner and the complete original coordinator, linearizer, snapshot
and dirent emitter. Each object has two byte-identical empty-PATH compilations.
The graph contains 12 ABI records, five declared rel32 imports, seven exports
and 4,000 bytes of metadata. Ten subject compiler processes plus the original
Core gate compilation produce 11 actual HIA compiler processes and one
ordinary native gate call.

The verifier binds complete linked text and metadata, including every declared
relocation and export. All seven complete call graphs pass the original
standalone stack policy. The maximum requirement is 60,160 bytes under the
65,536-byte budget, including three times the complete call bound, the caller
return and the 4,096-byte reserve.

The original build snapshots all 303 source inputs. Its two internal decoder
invocations retain their argv and tool identities, but not separate raw decoder
streams. The [independent saved graph audit](../validation/native-ext2-dir-fd-stat-owner-v1-20261222/saved-audit-r1/README.md)
records its own new decoder input, stdout, stderr, tool and exit status.
That audit rereads all 303 source files, 350 graph artifacts and 16 original
qualification files without compiling, loading or calling a subject.

## Actual host behavior

The [native and saved evidence](../validation/ext2-dir-fd-stat-owner-v1-20261222/host-r1/README.md)
records 523 actual HIA export returns:

| Campaign group | Actual returns |
| --- | ---: |
| Original owner scenarios, with one intended directory-nr5 result change | 215 |
| New metadata and refusal boundaries | 120 |
| Real ext2 directory variants | 6 |
| Seven continuous lifecycles, 26 calls each | 182 |
| **Total** | **523** |

The focused metadata cases include 46 successes and 74 refusals. They exercise
UID/GID boundaries, signed time boundaries, raw block counts, block and inode
sizes, canonical and typed corruption, FD precedence, aliasing, terminal
generations, output suffixes and the metadata/data-traversal distinction.
The six real directory variants come from three complete retained e2fsprogs
images.

Each continuous lifecycle keeps the same image, context and output allocations
through actual init, open, stat, dup, getdents, seek, close and reuse calls.
It checks shared OFD cursors, independent opens, final-alias reclamation and
generation changes on OFD reuse. The remaining 341 cases use independently
constructed preconditions and execute their selected export against those
states.

The harness compares every image, context and output byte, plus all allocation
guards, with the independent model. It loads immutable sealed file bytes,
checks all seven export addresses and the complete loaded text before and after
the campaign, and records attempted and returned calls separately.
Actual entry totals are 21 init, 95 open and 407 dispatch returns.

Five synthetic observation controls reject wrong returns, changed context,
changed stat data, changed suffixes and changed guards. Two actual loader
controls exercise an invalid file and rejection after successful load. Their
counts remain separate: three load attempts, two successful CDLL returns and
one admitted campaign load.

Saved mode replays all 523 observations from the complete retained buffers and
journal with zero library loads and zero new subject calls. Both native and
saved modes bind all 306 declared source inputs and read them completely.
Each invokes the read-only decoder twice. Neither host mode recompiles HIA
objects or reruns the native gate.

The archive retains 835 compressed full-buffer files, 523 observations,
1,046 begin/return journal rows, three complete 306-file input snapshots and
all original durable process records. Full member bytes and modes are checked
against the original files. Packaging integrity and runtime behavior have
separate reports.

## Build and integration

The versioned
[build and CI entry points](native-ext2-dir-fd-stat-owner-v1-ci.md)
provide source controls, exact qualified-tool restoration, a fresh graph,
native execution and saved replay. Restoration preserves the original compiler
qualification reports and revalidates them with the original validators.

The default regular-file fstat provider has a different saved-frame/state
contract, `[6,7,6]` with roots 128/4096/9024. Integrating this directory owner
requires an explicit FD/OFD authority and immutable-image lifetime bridge.
The next ordinary composition also needs the original directory probe/replay
transaction to meet its caller's complete stack budget.

The [whole-Linux ledger](../compatibility/coverage.json) records this ordinary
typed-directory sub-scope under fstat while retaining `IN_PROGRESS`.
All 422 syscall obligations, 347 source-family obligations and 17 whole-system
gates remain pending as complete obligations.
