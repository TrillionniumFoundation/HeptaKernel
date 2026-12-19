# HIA rolling snapshot record lookup

This new HIA candidate locates and checks one retained record in an immutable rolling-clock snapshot. It is source-only and has not been compiled, interpreted or activated.

`native_pit_rolling_snapshot_record_offset(snapshot:readbuf,wanted_epoch:u64)` accepts a complete 114,816-byte reservation view. It first checks the shape and header, then the positive published global epoch and retained-window inequality `E-wanted < C`. Only then does it compute the relative ring address. The selected record must retain the full global next/previous stamps, fixed status markers, ordered read counters and a valid rearm count or terminal zero. Success returns the 224-byte record's relative offset; refusal returns UINT64_MAX. The function writes nothing.

The source has two functions, fourteen blocks, 142 operations, twenty control edges and nineteen private calls. Its little-endian decoder loads eight bytes per call. At most 152 bytes are loaded; no loop scales with the global epoch. The whole returned record is bounded by the view, including the 160-byte frame payload. Frame contents are not inspected by this metadata lookup.

The snapshot count policy permits each read counter to equal 1,048,576 after its last admitted increment. This accepts the retained saved state; it does not permit another device operation, whose existing clock admission remains strictly below that value. Phase3 may reflect a manual stop before the epoch limit. Only the record exactly at the limit requires a zero loaded count.

A stable readbuf is a caller obligation. Byte loads do not create an atomic snapshot. Successful numeric checks do not prove a hardware event occurred, a complete history survived ring overwrite, or a frame matches a CPU trace. Those relations remain separate. The old clock reader, default caller and clock source are unchanged.

The accompanying derivation states the general no-underflow, Euclidean modulo, complete-extent and bounded decoding arguments. Its finite tuple examples supplement those arguments and do not execute HIA. The first ROOT text partition returned empty block bodies and was rejected; that failure is preserved. A distinct declaration-offset reader then covered all 142 operations, 20 edges and 19 calls. Independent review and compiler/caller qualification remain pending.
