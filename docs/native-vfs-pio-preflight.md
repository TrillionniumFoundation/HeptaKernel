# Native positional admission before user copying

`src/x86_vfs_pio_preflight.hepta` supplies a read-only, full-width admission
result for `pread64` and `pwrite64`. It determines the amount permitted by the
existing bounded file owner before a transport accesses the user address.
It does not copy payload or publish file, cursor, descriptor or pin state.

The separately locked borrowed-view compiler builds this component. Its native
entry has two exact roots:

```text
vfs_pio_preflight(request: readbuf136, state: mutbuf9024) -> u64
```

The request contains saved128 followed by an opaque eight-byte transport
suffix. The state is the existing 8992-byte descriptor/OFD/inode graph and
32-byte execution pin. Both roots remain byte-for-byte unchanged despite the
retained helper ABI's mutable state type. The suffix is never read. A
nonnegative return is the admitted amount; negative errno is encoded in all
64 bits.

## Admission and positional behavior

Admission follows this order:

1. Exact request and state lengths, before any payload access.
2. Low-32-bit syscall number, accepting only 17 and 18; then a nonnegative
   signed 64-bit explicit offset from saved R10 at byte 64.
3. Low-32-bit descriptor identity, slot consistency and access permission.
4. Numerical user range, bounded by `(1 << 47) - 4096`.
5. Count at most 4096 and explicit offset plus requested count at most
   `INT64_MAX`.
6. Complete canonical graph, execution-pin identity and active-writer
   invariant.
7. The existing file-byte amount and required inode-generation headroom.

The component deliberately omits the old transport's fixed mapped-window
check. A numerical address can be admitted even when no page is mapped there.
This is a prerequisite for a subsequent faultable transport, not evidence
that the caller owns or can access that memory. The numerical limit, bounded
count and exclusive stable graph remain explicit profile restrictions.

For `pread64`, the amount is the requested prefix still available at the
explicit file offset. EOF returns zero. O_APPEND does not affect a read.
Neither OFD nor inode generation needs headroom because the positional read
owner changes neither. The full graph must still be valid.

For `pwrite64`, represented O_APPEND chooses the current file size, matching
the retained Linux-compatible append behavior. Otherwise the explicit offset
chooses the start. A capacity-limited positive prefix is admitted; a positive
request with no capacity returns `-ENOSPC`. Positive writes require inode
generation headroom. Zero-length requests do not consume a generation.

Neither operation uses the shared OFD cursor or requires OFD-generation
headroom. Tests place that cursor at `INT64_MAX` and its generation at
`UINT64_MAX` to check this distinction. Negative explicit offsets precede
descriptor errors; positive offset-plus-count overflow follows descriptor
and numerical address checks. These crossed errors are tested independently.

The entry retains **17 byte-identical read-only helper bodies** from the
existing positional owner. `tests/vfs_pio_preflight_support.py` verifies the
entire dependency closure, original owner binding, exact source ordering,
and absence of store instructions or write effects. The new entry itself
selects the read-only path and supplies zero OFD-generation consumption to
the existing amount helper.

## Native qualification

The final r2 campaign is **PASS**:

| Observation | Count |
| --- | ---: |
| Independent complete request/state comparisons | 3623 |
| Above cases also compared with a separately compiled original Core owner | 1568 |
| Protected-memory calls | 38 |
| Actual Linux positional syscalls | 648 |
| Normally returning compiled incorrect controls detected | 16 |
| Guest executions in this campaign | 0 |

The independent oracle decodes the byte graph and uses unbounded Python
arithmetic. Every call checks both complete roots and four surrounding
canaries. The matrix includes access modes, append, EOF, capacity, all
descriptor identities, nonidentity OFD/inode placement, execution pins,
malformed graphs, exhausted generations, unsigned/high register bits, root
lengths and crossed error order. Original-owner comparisons use fresh cloned
state and the original mapped-window subset; they are a subset of the 3623
cases, not additional cases.

Protected-memory checks place correctly shaped request/state roots at both
exact boundaries of physically read-only regions. Malformed roots can both
be inaccessible. Unknown numbers, negative offsets and out-of-range
descriptors are also tested with inaccessible state. Real inaccessible
addresses are supplied as the user address and opaque suffix value. Two
further calls put the actual eight-byte suffix beyond saved128 in a
`PROT_NONE` page; both operations return correctly without reading it.

The 648 Linux **6.18.64** comparisons invoke actual `pread64` or `pwrite64`
with valid buffers, high syscall/descriptor register bits, access modes,
append, three initial sizes, three explicit offsets and three counts. Every
case checks the complete destination/source buffer, complete resulting file
and unchanged shared file offset. Cases remain within the native RAM-file
capacity. These are host Linux observations, not a boot of the pinned target
Linux version.

The sixteen compiled controls return normally before being detected. They
omit number truncation, negative-offset admission, access permission,
numerical range, count or offset-overflow admission, graph or pin checks,
or active-writer exclusion; select the wrong offset register; require an
OFD generation; apply append to a read or ignore append on a write; misuse
inode-generation headroom; or narrow a full-width errno. Every control has
its own retained HIA source, two native compiles, object, sealed link and
complete observed roots.

## Build identity and evidence

Native prelink admission records one object, one ABI record and zero
relocations. Two empty-PATH compiler outputs are identical. Admission and
linking use the same sealed memfd bytes; complete object, linked text and
loaded text are checked. All 55 source inputs are reread unchanged.

| Artifact | SHA-256 |
| --- | --- |
| Positional preflight source | `204c506313afa99c8b4313e111f5c1fe22fd91f8ca32570c70c6861d7c3bdf4d` |
| Native object | `93fbc6b30740a0e2c7072c1a6f574d4a3f8f35621e158c8c3047db78af40bbdd` |
| Linked shared object | `4ad4f714cc02788a81584f5edbecc1829c4dc9e11cdd4885f885b177b52cc5c2` |
| Complete loaded text | `61b3c3e5b77019d5b393bb4866a0c341fdcf0b17390356ae1fa09b964a301c21` |

The [complete original evidence](../validation/native-vfs-pio-preflight-20261208/)
retains the initial compile and both complete campaigns, including every
native control and all observations. Its standalone verifier checks every
member and mode without executing archived code.

```sh
make test-vfs-pio-preflight \
  HEPTA_COMPILER=/qualified/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/link-views-compiler \
  NATIVE_VFS_PIO_PREFLIGHT_OUTPUT=/new/positional-admission
```

An admitted count is not a copied count. Native fault recovery, staged
positional publication, mapping races, concurrent file ownership, broader
filesystem behavior and complete syscall obligations remain separate work.
Full Linux acceptance remains **HOLD**.
