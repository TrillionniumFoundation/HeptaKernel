# Rolling snapshot interval to timespec64 — HIA source

`native_pit_rolling_snapshot_interval_lower_timespec64(output, snapshot, first, last)` connects the reviewed rolling-record locator to the reviewed rolling elapsed-time conversion. Its four arguments are a mutable output view, an immutable snapshot view, and two complete u64 epoch labels. The u32 status is 0 on normal success, 1 on invalid or unavailable input, and 2 when output is shorter than 16 bytes.

The short-output check takes precedence and reads no snapshot bytes. Both positive, ordered labels must be present in the same snapshot and pass the complete record/header checks. The last label must also be strictly below the header's lifetime limit. All admission-refusal paths leave the output unchanged. On normal success the component writes only the first 16 bytes as little-endian signed64 seconds and normalized nanoseconds.

## Retention and time semantics

A lifetime limit larger than512 does not create more than512 record slots. Both labels in one snapshot can differ by at most511; this lower-bound formula credits at most510 complete windows. Its largest retained-pair output is therefore `{seconds:25, nanoseconds:208023587}`. An initial label already overwritten by the ring is refused, including when a long retransmit timeout spans more retained records than fit in the snapshot. Capturing longer history requires a separate provenance-bound checkpoint or trace protocol.

The numeric result is conditional on the clock's timing contract. An immutable byte buffer with matching metadata does not itself establish a hardware event, a common clock generation or an elapsed physical time. The160-byte frame payload is not read by this interval helper.

## Complete source composition

The new entry has seven blocks and18 operations. Four complete functions are copied without any body edits from the record locator and rolling elapsed components. The combined source has five functions,32 blocks,209 operations,39 control edges and24 syntactic call sites. All function-global names are unique; all new uses, call signatures, effects and eight new branch edges have been inspected.

At most312 logical byte loads inspect snapshot metadata. At most16 byte stores touch the output. A legal immutable snapshot, exclusive physically disjoint output, excluded asynchronous writes and normal memory-operation completion are explicit requirements. A trap during a store is not a transactional rollback guarantee.

The source, exact reuse identities,14 integer illustrations and ABI contract are retained here. HIA interpretation, compiler invocation, generated-code execution and device/guest calls are zero. Caller integration and qualification remain separate work; the default runtime and qualified component counts are unchanged.
