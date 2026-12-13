# Owned-page pathname metadata

The ordinary disk-init syscall frame now accepts bounded pathname input from
its initial process pages and anonymous-memory window for `stat` (4), `lstat`
(6), and `newfstatat` (262). The input can cross two independently owned frames.
The metadata output can use the existing owned-page route or the resident
legacy window. The implementation remains a 77-object HIA composition; it adds
no native provider and preserves the original 64 objects.

This is the resident two-file, single-component namespace. It does not provide
general pathname traversal, mounted-filesystem metadata, arbitrary usercopy,
page-fault recovery, multiple processes or complete Linux compatibility.
`open` and `openat` pathname input are outside this change. Full Linux
acceptance remains **HOLD**.

## Native sequence and preservation

`src/disk_init_usercopy_frame.hepta` selects the new route when either the
metadata output is outside the legacy window or the full-width pathname start
is in `[0x40000000, 0x40008000)` or `[0x40200000, 0x40240000)`. A request with both
pathname and output in the legacy window delegates to the retained VM/frame
owner. `fstat` has no pathname and preserves its existing route.

The caller snapshots the original registers and the complete 4 KiB legacy
page, then invokes the unchanged ordinary packet provider. For an owned
pathname, a separate 64-byte input request and 192-byte plan occupy offsets
79704 and 79768 in the existing 81920-byte context. They are disjoint from the
metadata output request and plan. The original ownership planner admits a
readable prefix of at most 64 bytes. The separately bound native terminal
copies that prefix into the private staging page. Both use the original
process ownership book; the caller never treats a virtual address as an
unvalidated physical address.

The caller checks the planned prefix bound before transfer and requires the
terminal to report precisely that prefix. A NUL in the copied prefix admits
the captured string, even when the following page is inaccessible. A complete
64-byte capture is forwarded to the existing metadata owner, whose bounded
name parser reports `-ENAMETOOLONG` when no NUL occurs. An incomplete prefix
without a NUL retains the original out-of-window pathname for the metadata
owner, preserving its `-EFAULT` and flag/descriptor precedence. A failed input
plan with `-EFAULT` uses the same owner path; structural planner errors and
inconsistent terminal results return `-EIO`. The native terminal may copy
readable bytes after a NUL within the admitted prefix; bytes beyond the prefix
are never scanned or required to be readable.

`stat` and `lstat` normalize only a private packet to the original
`newfstatat` owner. The complete original packet is restored before output
planning or return. This retains full syscall and argument words, including
ignored fields and high bits where the existing owner uses low-32-bit Linux
integer semantics. Null pathname with `AT_EMPTY_PATH` retains its existing
special handling. Metadata errors occur before the output planner and do not
change its retained request or plan.

Successful metadata occupies 144 staging bytes. For an owned output, the
existing planner and terminal copy the accessible prefix; a complete record
returns zero and a shorter prefix returns `-EFAULT`. For a legacy output, the
complete record must fit within the 4 KiB window before any output byte is
written. Only those 144 selected bytes change. Input is captured before output,
so pathname/output aliasing is supported inside this bounded contract. The
canonical FD/OFD/inode graph and shared file cursor remain unchanged.

The source authoring script and ABI manifest are byte checked during native
compilation. Ordinary and privileged imports retain their separate contracts;
this change does not assert a unified mixed-profile verification gate.

## Qualification

The new native-caller campaign executes 102 actual HIA entries against
instrumented ordinary import doubles. It compares every byte of the raw
frame, legacy page and complete 81920-byte context and checks exact import
arguments/order. It covers bounded NUL capture, complete nonterminated input,
empty names, descriptor and flag precedence, legacy-output endpoints,
independent input/output plans and unexpected planner/terminal results.
It performs no privileged host operation and does not substitute for guest
execution. The existing 582 caller controls remain passing separately.

Two independent ordinary disk programs run on PC and Q35 using one frozen
77-object image. They exercise initial data and stack pathname pointers,
cross-page and noncontiguous anonymous frames, read-only source pages, NUL
before inaccessible pages, incomplete unterminated prefixes, 64-byte
nonterminated strings, empty-path descriptors, full-width pointer rejection,
legacy and owned outputs, output prefix failure, aliasing and unchanged shared
file cursors. The programs are generated after the kernel image and observer
inputs are frozen. QMP reads, stops and quits the guests; it does not inject
results or mutate guest memory.

Expected allocation, page contents, metadata records, register returns and
error codes derive from the input disk and independent Python specifications.
The observer compares complete physical pages, original register snapshots,
canonical VFS state, both plans, immutable runtime text and the disk snapshot.
The qualification requires zero supervisor page faults and releases all test
anonymous allocations while retaining the initial six process frames.

Use the normal pinned build inputs described in [the build guide](build.md):

```sh
make test-disk-init-owned-path-caller test-disk-init-owned-path-runtime
```

The caller target uses the source-bound native object from the selected runtime
build. The guest target uses `tests/test_disk_init_owned_stat_runtime.py
--owned-paths`. The existing `test-disk-init-owned-stat-runtime` target retains
its separate metadata-output regression workloads. The new targets and their
artifacts are included in the native ext2/VFS GitHub workflow.

A preparation-only run assembles the two user programs and executes the pure
independent models without starting a guest:

```sh
python3 -B tests/test_disk_init_owned_stat_runtime.py --prepare-only \
  --owned-paths --output build/owned-path-preparation
```

A build report remains `BUILT` with `runtime_qualified: false`. Only the
separate unfiltered four-boot qualification report can set
`bounded_owned_pathname_qualified: true`. The development `--smoke` option
never sets that qualification flag.
