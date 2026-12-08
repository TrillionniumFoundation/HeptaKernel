# Native write admission before input access

`src/x86_vfs_write_preflight.hepta` separates the existing bounded write
owner's admission decision from input access and publication. It returns an
admitted byte count or a full-width error while preserving the complete
request and canonical file state. This is a standalone native export; the
existing default router continues to use its qualified I/O providers.

The operation has no privileged instruction and never dereferences the user
address or internal-context value carried in the request. A later input
transport must still validate ownership and accessibility before reading
bytes. Neither that transport nor fault recovery is established by this
component. Full Linux acceptance remains **HOLD**.

## Exact ABI and order

The borrowed-view entry is:

```text
vfs_write_preflight(request: readbuf, state: mutbuf) -> u64
```

The request has exactly **136 bytes**: saved128 followed by an opaque
eight-byte internal-context suffix. This entry does not read that suffix.
The state has exactly **9024 bytes**, retaining the descriptor/OFD/inode
graph and execution pin. The state type preserves the unchanged helpers'
existing signature; all invoked effects are `read,trap`. The caller supplies
stable disjoint allocations, and the test executes valid calls with both
complete allocations physically read-only.

The entry checks the following in order:

1. Exact request and state lengths before any payload access.
2. Linux low32 syscall number, accepting write number 1.
3. Low32 descriptor, addressed slot shape and write permission.
4. The retained numeric user bound, using `address <= T` and
   `count <= T - address`, where `T = 2^47 - 4096`.
5. The bounded profile's maximum requested count of 4096.
6. Complete canonical graph, execution-pin identity and active-writer rule.
7. Original shared cursor plus requested count within `2^63 - 1`.
8. The retained write-amount calculation, including append, RAM capacity,
   zero-length behavior and generation headroom.

The result is 0–4096 for admission or the complete 64-bit negative errno
pattern. A numeric range check alone does not admit the pointed-to memory.
For example, a valid numeric address pointing to an inaccessible page can
receive a positive preflight result, because accessibility belongs to the
subsequent transport. Descriptor and state failures can be resolved before
that transport runs.

The 4096-byte count and inode capacities, finite generation policy,
exclusive-owner graph and fixed four-level numerical profile remain scoped
assumptions. In particular, generation exhaustion retains the original
write owner's `-EIO` result. It is not replaced with another adapter's errno.

## Unchanged owner logic and native custody

Seventeen transitively required helper bodies are byte-identical to the
qualified `x86_vfs_exec_io_syscalls.hepta` source. The binding verifies their
complete bodies and rejects a write effect or buffer store in the selected
closure. The new entry selects and orders those read-only operations; it
does not import the transfer or publication functions.

The existing, independently locked borrowed-view compiler produces the
object twice with an empty PATH. Its native prelink admission has **one
object, one ABI record and zero relocations**. Admission and linking consume
the same sealed memfd bytes. The host resolves the actual exported symbol's
offset within `.text` and checks every loaded text byte before and after
execution; the public call has a true u64 result type.

## Host qualification

| Observation | Count |
| --- | ---: |
| Complete read-only request/state comparisons with an independent byte-graph oracle | 1474 |
| Cases also compared with the unchanged native sequential owner | 699 |
| Exact start/end calls with physically read-only allocations | 16 |
| Wrong-shape calls with all payloads inaccessible | 6 |
| Early number/FD refusals with inaccessible state | 3 |
| Inaccessible user address and context-suffix probe | 1 |
| Normally returning compiled incorrect variants detected | 10 |
| Guest executions / Linux syscall comparison calls | 0 / 0 |

The 699 retained-owner comparisons are a subset of the 1474 directed cases.
They compare admitted amounts or errors on the existing mapped profile;
the original owner runs against separate cloned state. The preflight's own
136 request bytes, 9024 state bytes and all four surrounding canaries remain
unchanged on every case.

The independent oracle decodes bytes into graph relationships and uses
unbounded Python arithmetic. It does not call the new native helpers to
derive expected values. Cases cover shared descriptions, nonidentity FD/OFD
placements, both inodes, access modes, append, empty writes, full files,
maximum cursors/generations, malformed graph/pin fields, low32 decoding and
error precedence. Runtime controls bypass each significant admission rule,
ignore append or generation headroom, or narrow the EFAULT result. All ten
compile, link and return normally before the wrong decision is detected.

The final run is r4. R1 remains a failed compiler experiment: the initial
two-view/u64 entry used the older Core top-level profile and was refused.
R2 compiled and linked under the correct borrowed-view profile, then the
host harness incorrectly measured loaded text from the export wrapper
instead of the section base. That harness check failed before its campaign.
R3 passed after resolving the symbol offset. R4 repeats the same behavior
with the prelink source and Make fragment explicitly frozen as inputs.
All four original directories and reports remain in the
[complete evidence archive](../validation/native-vfs-write-preflight-20261208/).
The two passing runs must not be added together as independent coverage.

## Reproduction

```sh
make test-vfs-write-preflight \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  NATIVE_VFS_WRITE_PREFLIGHT_OUTPUT=/path/to/fresh-output
```

The checked-subview workflow requires this host gate and retains its output
alongside the existing provider and router reports. This component supplies
write admission only. Input access, recoverable faults, partial-transfer
publication, copyout and general user-copy integration remain separate open
requirements; a local host pass does not establish remote CI completion.
