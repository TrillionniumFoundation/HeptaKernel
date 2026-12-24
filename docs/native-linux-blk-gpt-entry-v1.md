# Synthetic copied GPT entry predicate

Standalone ordinary HIA machine-code observation of pinned Linux
`is_pte_valid` for synthetic bytes in memory. No disk read/write, mount,
partition creation, GPT table parsing or production integration is done.
The function is not a full GPT validator.

ABI: 136-byte input (u64 last-LBA observation followed by a 128-byte
synthetic packed entry), 8-byte u64 result 0/1; both numeric fields
little-endian. Wrong shape returns adapter -22 as u64 without writing.
The Linux predicate only checks nonzero type GUID and two independent
inclusive bounds. It does not check start<=end or unique GUID, names or
attributes. The candidate reproduces that scoped predicate, not a stronger
general GPT validation contract.

The reference preserves original GUID typedef/macro/comparison, packed
attributes and record, and pinned original C predicate, with host little-endian
check and exact width/offset assertions. The host wrapper only copies
synthetic bytes. Original C O0/O2/UBSan, independent byte-based model and
two cold native builds agree, including all 128 single-bit type GUIDs,
inclusive limits, reversed bounds and unrelated randomized record bytes.
Five compiled mutations and shape/no-write controls are retained.

    python tests/test_linux_blk_gpt_entry_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

See source lock for the linux_efi.h alias distinct from the partition efi.h
file. This does not establish whole-kernel replacement or actual partition
acceptance.
