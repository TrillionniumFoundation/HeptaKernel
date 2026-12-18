# Checked Linux byte jhash

This component implements the byte-oriented `jhash` operation from Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` for x86-64 little-endian. The current checkpoint is **SOURCE_ONLY**. It has not been compiled or run.

## Interface

`native_linux_jhash_checked(readbuf key, u32 length, u32 seed) -> u64`

Length is measured in bytes. On success the complete u64 return is the zero extension of the Linux32-bit hash. A short positive view returns `0x1_0000_0000`. The separate value is needed because every u32 value can be a legitimate empty-key hash.

The borrowed machine interface uses RDI for the base, RSI for the 64-bit byte extent, EDX for byte length and ECX for seed; RAX holds the encoded result. It is a four-machine-argument checked interface, rather than the Linux C pointer ABI. HIA metadata predicts one export with parameter types [6,3,3], result1, effects10, contract1, symbol2 and zero external call sites.

A legal readbuf has stable readable backing for its declared extent throughout the call. The component neither modifies nor retains it. Input may have arbitrary byte alignment. Bytes beyond length are ignored. This is an ordinary-memory contract and excludes MMIO, volatile or concurrent changes.

For zero length, the source returns `wrap_u32(0xdeadbeef+seed)` before even querying the view length. For positive length it first checks extent>=zero_extend_u64(length). Short views return before loading any data. The largest legal requested extent, 4,294,967,295 bytes, fits the declared 64-bit usize; that fact is not an ILP32 portability claim.

## Algorithm and reference

The three unsigned32 lanes start at `wrap_u32(0xdeadbeef+length+seed)`. Prefix groups are processed while more than12 bytes remain. Their three four-byte little-endian words feed the exact Linux six-round mix. The final1–12 bytes follow the original switch's descending byte order, then use the complete seven-round final function once. Empty keys do not use final.

The private rotate, final and four-byte reader retain the complete earlier jhash2 bodies with only private-name changes. All lane additions and subtractions wrap at32 bits before a rotation. Checked left shifts widen first; their maximum values remain in range.

The standalone reference preserves the complete original byte jhash body and its actual unaligned memcpy macros, together with the previously frozen full rol32/mix/final reference. It fixes GNU11, 8-bit bytes, u32 widths, LP64 and little-endian order. A future fixture will pass an aligned independent byte copy to original C, and may separately give HIA an unaligned view. This avoids using an unaligned C pointer conversion as an oracle.

## Current evidence

The source has4 functions,20 blocks,137 typed operations,17 private calls and no imports. The authored pure-data check verifies complete source inverses, all12 tail schedules, address boundary arithmetic, CFG reachability, SSA use/definition and typed calls/edges. The expected metadata is352 bytes. These checks have no compiler or native execution credit.

Complete artifacts are in `validation/linux-jhash-checked-source-8180/`, including the frozen source inventory, original reference files, source/reference relations, source-data check and semantic argument. The actual compiler/object/native/kernel fields in `compatibility/linux-jhash-checked-abi.json` remain null. Fixture construction and independent finite qualification are subsequent stages.

This byte interface is separate from the existing `native_linux_jhash2_checked` word-count interface and the fixed `jhash_1word/2words/3words` exports. None of those existing sources or observations is modified here.
