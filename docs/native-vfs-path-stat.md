# Native pathname stat for the resident file namespace

The ordinary HIA component
[`src/x86_vfs_path_stat.hepta`](../src/x86_vfs_path_stat.hepta) implements the
bounded metadata behavior of x86-64 **stat(4)** and **lstat(6)** for the existing
two resident regular files. It resolves a dynamic pathname directly to an inode
and publishes the same 144-byte format as the [fstat owner](native-vfs-fstat.md).
It opens no descriptor and changes no FD/OFD reference count, generation, flag,
or file position.

The closed ordinary native build and independent host campaign **PASS**. The
campaign executed **18,671 native component calls** over caller-owned arrays.
The current runtime/router is unchanged: no actual syscall, guest execution,
privileged operation, or user-memory transport is qualified by this increment.
Full Linux acceptance remains **HOLD**.

The [ABI contract](../compatibility/native-vfs-path-stat-abi.json) records the
wire format, error order, source identities, retained-body adaptations and finite
scope. The [tracked qualification receipt](../validation/native-vfs-path-stat-20261212.json)
indexes the component evidence.

## Ordinary native boundary

```text
native_vfs_path_stat(q:readbuf, user:mutbuf, state:readbuf) -> u64
effects(read, write, trap)
```

| View | Exact bytes | Contents and ownership |
| --- | ---: | --- |
| `q` | 224 | Immutable saved register bytes 128 followed by namespace bytes 96 |
| `user` | 4096 | Caller-owned bytes representing `[0x600000,0x601000)`; contains pathname and output |
| `state` | 9024 | Immutable canonical FD/sidecar/OFD/inode state 8992 plus execution pin 32 |

The views expand into six scalar pointer/length register words. They must be
accessible, nonaliasing roots held stable during the ordinary call. The pathname
and output may overlap **inside the single user view**.

Low32 saved RAX at offset 0 selects stat 4 or lstat 6. Full-width RDI at offset 24
is the pathname address; full-width RSI at offset 32 is the output address.
Other registers do not affect the operation. `newfstatat(262)`, `fstat(5)` and
`statx(332)` return `ENOSYS` through this export. The separate fstat owner
continues to own syscall 5. Results are complete u64 values: zero or a negative
errno in two's-complement encoding.

## Dynamic pathname policy

The namespace begins at q offset 128 and contains two 48-byte rows:

| Row-relative offset | Field |
| --- | --- |
| 0 | u64 inode identity, 1 or 2 |
| 8 | u64 name length, 1..31 |
| 16..47 | 32 name bytes, followed by zero padding |

Named bytes must be nonzero and different from `/`; unused name bytes must be
zero. Both rows are validated and names must be distinct. Names are dynamic:
there is no `alpha`/`beta` special case. Swapped inode selections and two distinct
names selecting one inode are admitted. This bounded catalog does not implement
general hard links or directories.

The component retains the
[existing open-path rules](native-vfs-open-syscalls.md):

- The full pathname pointer must start within the represented 4096-byte window.
- Scanning stops at NUL and examines at most 64 bytes. A captured nonempty name
  has 1..63 bytes, including an optional leading slash.
- Relative components use implicit low32 `AT_FDCWD`. One leading slash is also
  accepted. No dirfd argument is read from this stat/lstat request.
- A second/trailing slash, `/` alone, `.` or `..` returns `EOPNOTSUPP`.
- An empty name or unmatched supported component returns `ENOENT`.
- Sixty-four nonzero bytes without NUL produce `ENAMETOOLONG`; reaching the page
  end earlier produces `EFAULT`.

The scan limit is checked before the next page-boundary check. Thus offset 4032
with 64 nonzero bytes returns `ENAMETOOLONG`, while offset 4033 with 63 nonzero bytes
returns `EFAULT`. A NUL at the final accessible byte is consumed before any later
read. A supported captured component longer than the catalog's 31-byte limit
simply fails to match a valid row.

There is no symlink, nested traversal, mount, permission-resolution or
`AT_EMPTY_PATH` behavior here. Stat and lstat coincide because both represented
inodes are regular files.

## Admission order and preservation

All pathname and metadata reads finish before the first output store:

1. Require exact root lengths.
2. Require low32 RAX to select stat or lstat.
3. Capture the bounded pathname, retaining any capture error as a scalar.
4. Validate the complete canonical FD/sidecar/OFD graph and both inode sizes.
5. Consume a retained pathname capture error.
6. Validate both namespace rows, including padding and name uniqueness.
7. Validate the component and resolve its inode.
8. Validate the original execution pin.
9. Require the existing absence-of-active-executable-writer invariant.
10. Admit the complete 144-byte output interval.
11. Read the resolved inode's current size and publish metadata.

| Condition | Full-width result |
| --- | ---: |
| Successful publication | 0 |
| Incorrect root lengths | -22, `EINVAL` |
| Unsupported syscall number | -38, `ENOSYS` |
| Invalid graph, namespace, execution pin, or active-writer invariant | -5, `EIO` |
| Path capture or output interval outside the represented window | -14, `EFAULT` |
| Empty pathname or missing supported component | -2, `ENOENT` |
| No NUL within the bounded 64-byte scan | -36, `ENAMETOOLONG` |
| Unsupported component syntax | -95, `EOPNOTSUPP` |

Canonical graph failure precedes consumption of a captured path error; namespace
failure precedes unsupported/missing lookup; lookup failure precedes pin and
output checks. A missing path with an invalid output pointer returns the path
error. These are this qualified component's rules, without a claim to every
error precedence of general Linux pathname resolution.

No free descriptor is needed. Empty and full canonical descriptor tables, and
otherwise valid exhausted FD/OFD generation counters, can be observed. There is
no open/fstat/close composition, descriptor reservation, or temporary reference
change.

A refusal preserves every byte of all three roots. Success preserves all q and
state bytes and changes exactly the 144-byte output interval. The last valid
output address is **`0x600f70`**. The preserved state includes inode contents and
unowned tails, shared cursors, descriptor metadata and the execution pin.

An output interval overlapping the original pathname is valid because lookup
finishes first. Publication replaces that interval normally and never rereads
the pathname. The exclusive resident-view contract does not provide concurrent
writer synchronization or arbitrary machine-fault rollback.

## Resident metadata

The metadata follows the same explicit resident-copy policy as fstat. It
describes private in-memory copies and does not preserve the original disk
inode's device, timestamps, ownership, mode or allocation accounting.

| Offset | Width | Field | Value |
| --- | ---: | --- | --- |
| 0 | 8 | `st_dev` | 1 |
| 8 | 8 | `st_ino` | Resolved canonical identity 1 or 2 |
| 16 | 8 | `st_nlink` | Fixed 1 |
| 24 | 4 | `st_mode` | `0100600`, owner-readable/writable regular file |
| 28, 32 | 4 each | `st_uid`, `st_gid` | 0 |
| 36 | 4 | Padding | 0 |
| 40 | 8 | `st_rdev` | 0 |
| 48 | 8 | `st_size` | Current canonical size, 0..4096 |
| 56 | 8 | `st_blksize` | 4096 |
| 64 | 8 | `st_blocks` | Fixed 8 units of 512 bytes |
| 72..119 | 48 | Three timestamp pairs | 0 |
| 120..143 | 24 | Reserved words | 0 |

Each inode owns a fixed 4096-byte allocation, so the block count stays eight
even when logical size is zero. The fixed link count does not count dynamic
catalog aliases. FD access modes and positions do not change this metadata.
There is no new clock, mode mutation, hard-link creation, or general filesystem
accounting.

## Retained HIA and source binding

The [author](../tools/author_x86_vfs_path_stat.py) emits HIA text and ABI JSON.
All executable bytes come from the unchanged locked views compiler.

Fourteen complete fstat helper bodies retain canonical graph, FD/OFD/reference
readers, execution-pin/writer predicates and the output word writer, with private
names. The original fstat blocks `clear`, `clear_byte`, and `publish` are also
retained; a new entry supplies the admitted offset, inode, size and zero initial
clear index. Inverse name substitution restores the exact original blocks.

Seven complete open-path helper bodies retain scanning, namespace readers and
validation, component admission and lookup. Their predicates, constants, control
flow and view types stay unchanged. An explicit private reader maps the old open
path selector 32 to actual saved offset 24, and old dirfd selector 24 to constant
low32 `AT_FDCWD`. This declared register adaptation constructs no mutable
normalized packet.

| Retained source | Full source SHA-256 |
| --- | --- |
| `src/x86_vfs_fstat.hepta` | `35928d4a517706f792e01509f968140a75e22c083f2e431838475e35b7aaaff8` |
| `src/x86_vfs_open_syscalls.hepta` | `fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635` |

The [build helper](../tests/vfs_path_stat_support.py) checks complete source/ABI
recomposition, retained-body adaptations, and the original fstat/open bindings
back to their canonical owners. Only metadata publication and its byte writer
contain stores; state stays readbuf throughout.

The source has **40,729 bytes, 24 functions, 115 blocks and 608 operation or
terminator lines**, below the unchanged 1 MiB source, 128-function, 1536-block and
8192-operation limits. It uses ordinary `hepta.hia.program.link-views.v1`, effect
mask 14, and no external imports. No compiler profile or lock is changed.

## Actual ordinary native evidence

The component build passed on its first run:

```text
/dev/shm/heptakernel-f6856c2d6dc6/path-stat-native-r1/report.json
SHA256 d5cebadeb9a18ee9053dbe79c668590f453fbd15d6b2d75fabd0bc066291993d
```

The existing native gate admitted **one object, one ordinary contract-1 ABI
record and zero rel32 relocations**, using capacity 24. The ABI record has types
`[6,7,6]`, result u64, effect mask 14 and six register words. Both compiles used
an empty PATH and produced identical complete objects. The sealed link checked
all native text and the loaded shared-library text. The build binds 47 source
inputs and executes zero path-stat entries.

| Artifact | Identity |
| --- | --- |
| New HIA source | `50f20db8d2b603d8c49c237c76117e7edac6d97dff703c7460f021639a26ccf0` |
| ABI JSON | `e6dcff804764515d1cd2be3ed938326edaee2686153b4d871200164766352c05` |
| Native object, 31,560 bytes | `3f9c486a428dfc8191a7df081cf35de83fa6517aa1011c58bfb3326f824331ce` |
| Native text, 30,459 bytes | `60c4b5571b753d0c9b603396a631c71cc5b6a9a83cb04a686ffd23671c721912` |

### Independent host campaign: PASS

[`tests/test_x86_vfs_path_stat.py`](../tests/test_x86_vfs_path_stat.py) executed the
same complete native object using ordinary caller-owned arrays. Its report is:

```text
/dev/shm/heptakernel-f6856c2d6dc6/path-stat-host-r1/report.json
SHA256 912adf3756dc0b636caca34223e0949e7eb5cadff9553337dec03e7e01ffcae0
```

The frozen host test SHA-256 is
`464a5224134757ff4983f0be4b10aa60ac60a8d42bc8aa94e9a4704759a1dd70`.
It independently implements capture, namespace interpretation and stat packing,
with explicit attribution for the existing pure Python graph/pin reference
models. It derives expected inode and metadata bytes from fixtures, without
calling native fstat or constructing an open/close sequence.

| Actual host observation | Count |
| --- | ---: |
| Native component calls | 18,671 |
| Successful publications | 18,525 |
| Complete-root-preserving refusals | 146 |
| Complete request/user/state bytes compared | 249,118,914 |
| Canary bytes compared separately | 3,584,832 |
| Published stat-structure bytes compared | 2,667,600 |
| EFAULT / ENOENT / EINVAL | 29 / 20 / 15 |
| ENAMETOOLONG / ENOSYS / EIO / EOPNOTSUPP | 5 / 11 / 47 / 19 |
| Actual syscalls / guest boots / privileged executions | 0 / 0 / 0 |

The stat-structure count is a subset of the complete user-root comparison, not
an additional total. The campaign covers all sizes 0..4096 for both inode
identities and both selectors in 16,388 calls. Further groups include 1,024
descriptor-occupancy cases, 1,024 observational-history cases, 22 pathname/output
overlaps, 10 page-capture boundary cases, and 10 paired-error-order cases. It also
checks dynamic aliases/swaps, malformed names/padding/namespace, complete root
shapes, high register bits, unsupported syscall numbers, graph/pin/writer
admission, output ends, and absence of descriptor reservation.

All calls compare complete roots and surrounding canaries. Every refusal
preserves all roots; every success retains q and the entire canonical state.
The report rereads the frozen sources, compilers, objects and complete loaded
native text after the campaign.

A pure preflight evaluated all 18,671 expected results before native execution.
A saved-trace replay then checked the 18,671 records with the same host oracle.
Both add **zero native calls** and are not added to the campaign total. That
same-oracle replay is not an independent source audit; no such audit is claimed.

The compressed call trace is `calls.jsonl.gz`, SHA-256
`7336f0e2b2d82aed355328cf948fa79ac6adb84e3763d903d38200eae583f3fe`.
The evidence is finite ordinary-array qualification. It contains no protected
page test, signal-fault transport, raw Linux reference syscall, kernel entry,
physical-memory access, guest execution or runtime attachment.

## Reproduce

After qualifying the existing core and views compilers, use fresh output
directories:

```sh
python3 -B tools/author_x86_vfs_path_stat.py --check
python3 -B tests/vfs_path_stat_support.py \
  --core-compiler .toolchain/compiler/native-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --output /tmp/heptakernel-path-stat-native-fresh
python3 -B tests/test_x86_vfs_path_stat.py \
  --build-report /tmp/heptakernel-path-stat-native-fresh/report.json \
  --output /tmp/heptakernel-path-stat-host-fresh
```

The helper provides `build(output,args)`, `verify(built)`, `binding()`,
`source_paths()`, `identity()`, and `sha()`. Build arguments are `core_compiler`
and `views_compiler_dir`. The host harness can also run a pure-model preview;
that preview is kept separate from native qualification counts.

The current runtime, router and compiler profiles remain unchanged. A future
ordinary runtime attachment requires its own exact source/image binding and
guest qualification after this component is published. General Linux path,
symlink/link, directory, mounted-filesystem and faultable-copy semantics remain
outside this finite component. Full Linux acceptance remains **HOLD**.
