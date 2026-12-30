# CRC8 in native HIA — source and independent model stage

Three new HIA functions implement the complete CRC8 table-population and
checksum algorithms from `lib/crc/crc8.c` at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

**Source generation and independent source interpretation pass. Actual HIA
compilation, original-C compilation and native qualification are pending.**
The 10,549-byte generated HIA has three call-free functions and 23 blocks.
The source SHA-256 is
`fb1bd4d8f33e53264598cb1b645ff119331410e1a640517112527fbc58a284b9`.

## Interfaces

| HIA export | Logical parameters | Physical words | Result |
| --- | --- | ---: | --- |
| `native_linux_crc8_populate_msb_v1` | Mutable table view, raw polynomial | 3 | Zero on success, encoded EINVAL on short table |
| `native_linux_crc8_populate_lsb_v1` | Mutable table view, raw polynomial | 3 | Zero on success, encoded EINVAL on short table |
| `native_linux_crc8_v1` | Readonly pool, table offset, data offset, byte count, raw initial CRC | 6 | Full u64 carrying the byte result, or encoded EINVAL |

Table generation checks the complete 256-byte destination extent before any
access. It fills exactly those 256 bytes and preserves the remaining view and
allocation. The raw polynomial is selected to its low eight bits, matching the
original unsigned-byte argument. The original C population functions return
void; the HIA return is an explicit admission status.

The checksum uses one readonly pool so that the table and message can share
exact or partially overlapping storage. Every offset and byte count retains
its full unsigned 64-bit value. For nonempty input, the complete table and
message extents must fit the pool before the first load. Checks use subtraction
after ordered comparisons, so offset-plus-length wrapping cannot create an
accepted extent. No fixed capture-size or byte-count cap is introduced.

A zero byte count returns the low eight bits of the initial CRC without any
memory access. Unused table and message offsets are then ignored. This retains
the original zero-length behavior. Every successful checksum leaves the pool
unchanged, and the returned byte can initialize a later segment.

## Actual source-model results

The typed interpreter executes the generated HIA instructions. An independent
bit-serial model supplies each byte's expected polynomial update; it does not
reuse the HIA table-population recurrence.

| Retained check | Actual result |
| --- | ---: |
| Functional groups completed | 8 |
| Interpreted table-population calls | 552 |
| Interpreted checksum calls | 2,137 |
| Table bytes compared | 138,752 |
| Explicit readonly-alias calls | 54 |
| Admission refusals with zero memory access | 23 |
| HIA instructions interpreted | 2,000,971 |
| Actual native HIA calls / original-C calls / compiler processes | 0 / 0 / 0 |

Both directions cover all 256 polynomial bytes and all 256 table positions.
Additional calls retain high raw-polynomial bits and verify short-table
refusals. Checksum coverage includes every initial byte, arbitrary tables,
readonly aliases, empty views with large unused offsets, full-width invalid
extents and 8,193-byte messages. Four-part continuation produces the same
result as the independent bit-serial computation of the complete message.

The first source-model process exited successfully in 8.260022113 seconds,
with empty stderr. These are interpreted source results, not machine-code
execution results. The complete original command, process, streams, source
identities and report are retained in the
[source evidence](../validation/source-linux-crc8-v1-20261230/README.md).

## Original source and remaining work

The source lock retains the complete original `crc8.c` and `crc8.h`, the
`CRC8_TABLE_SIZE` definition, and all three unchanged original function bodies.
The original permission notice is preserved with those files and beside the
generated HIA in `src/linux_crc8_v1.LICENSE`.

Native qualification will complete the original C type/dependency closure,
observe the real void and unsigned-byte interfaces, compile the HIA through
the ordinary qualified tools, and compare actual memory/results with original
C. It also requires returning incorrect providers, protected-memory cases,
retained table/stream state and a saved-record replay with no new target
execution. Kernel-caller integration, other architecture ABIs and whole-Linux
acceptance remain open. The production default is unchanged.
