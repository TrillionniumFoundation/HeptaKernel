# Ordinary owned-directory field plan

`native_ext2_dir_owned_field_plan` converts one selected record of a complete,
provisional directory batch into an ordered six-field write plan. The ordinary
HIA source performs the candidate validation and field arithmetic. Python
independently constructs fixtures, observes native bytes and checks saved
artifacts. It does not implement the subject's runtime field planner.

This is a bounded component of the owned `getdents64` copy path described in
`native-ext2-dir-owned-copyout-design.md`. The planner does not dereference user
addresses, execute usercopy, recover from page faults, patch the final `d_off`,
commit OFD authority or select the default runtime. Its ABI keeps
`full_linux_acceptance=HOLD`, `default_runtime_integrated=false` and
`exact_user_fault_footprint_qualified=false`.

## Roots and plan ABI

The Disjoint-v1 export takes `stage:readbuf`, `slots:readbuf` and `plan:mutbuf`.
Their exact sizes are 4,096, 264,192 and 320 bytes. The single exported ABI record
uses parameter codes `[6,6,7]`, six register words, a `u64` result, effect mask 14
and contract 1. Four source functions have no imports or external relocations.
`compatibility/native-ext2-dir-owned-field-plan-abi.json` freezes the layout.

All plan words are little-endian `u64`. Bytes 0..63 are an immutable request:
selected record, emitted byte count, emitted record count, first live filesystem
cursor, user base address, and three required zero words. Bytes 64..127 hold the
selected record start, aligned record length, name length, previous record start,
current filesystem cookie, numeric envelope start and length, and `DIRFLD01`.
Bytes 128..319 contain six 32-byte descriptors. Each is a user address, byte
length, source kind, and either an inline value or an offset into the stage.
Inline values use little-endian encoding; source kind 0 is inline and 1 is a
stage slice.

| Order | Field | Length | Source |
| --- | --- | --- | --- |
| 1 | Previous record's `d_off` | 8 | Current filesystem cookie, inline |
| 2 | Selected record's `d_ino` | 8 | Stage |
| 3 | Selected record's `d_reclen` | 2 | Stage |
| 4 | Selected record's `d_type` | 1 | Stage |
| 5 | Selected name's trailing NUL | 1 | Inline zero |
| 6 | Selected name body | Name length | Stage |

For the first record, the previous record start is zero and its initial cookie
is `first_live`. For later records, the previous snapshot cookie supplies the
current cookie. Filesystem cookies are never inferred by adding output record
sizes. Padding is absent from the descriptors.

The numeric envelope begins at the previous record and ends at the selected
record's aligned end. The planner checks that it remains below or at the
exclusive `2^47` limit with a base strictly below that limit. This is arithmetic
validation only. The envelope does not mean that padding must be mapped, nor
that every byte in the envelope is a copy target.

## Admission and refusals

Before publishing any response bytes, HIA validates the complete emitted batch,
including records after the selected one. Counts, positions and record lengths
must agree exactly, with at most 64 records and 4,096 emitted bytes. Each snapshot
entry supplies a nonzero 32-bit inode, a strictly increasing cookie bounded by
1 MiB, a 1..255-byte name, type flags in 0..15 and a zero reserved word. The stage
must agree on inode, cookie, record length, full admitted type flags and every
name byte. Both snapshot and stage trailing NUL bytes are checked. Names may
contain embedded NUL bytes, but slash bytes are rejected. Unused slots, stage
padding and bytes after the complete batch are outside the candidate records.

Malformed root lengths or request fields return `-EINVAL`; inconsistent
candidate/snapshot data returns `-EIO`; an invalid numeric user envelope returns
`-EFAULT`. Each is represented as an unsigned 64-bit result. Refusal preserves
all three roots byte for byte. Success returns zero, preserves the two read
roots and the request, and writes the complete 256-byte response.

A protected caller must bind these inputs to its admitted enumeration
transaction and keep its snapshot/stage stable through the later copy phase.
This planner alone cannot authenticate a forged request or mutable external
state.

## Native qualification and saved replay

The test runner retains two identical actual Disjoint compilations of the
production source, two compilations of one semantic control, and one actual
Core compilation of the unchanged native prelink gate. It admits production and
control objects through two separate real gate calls and links the same sealed
object bytes that were admitted. Complete object, linked and loaded text are
compared. Original compiler qualification and source locks remain unchanged.

The independent byte oracle covers all name lengths 1..255 at each of three
selected positions, each position in a 64-record batch, malformed root lengths,
request and address boundaries, names and terminators, snapshot type bits above
bit 3, corrupted records, slash bytes, padding and suffix bytes. Read roots are
mapped read-only. Every logical root ends at an inaccessible page, with another
inaccessible page before its accessible mapping. Complete accessible mappings,
including all leading canaries and all 320 plan bytes, are retained and checked.

The compiled semantic control redirects only the NUL descriptor's address-word
store from byte 256 to byte 288. The later name-body descriptor overwrites byte
288, leaving precisely the NUL address word at its original poison bytes. The
campaign must detect that exact eight-byte difference against the independent
fixture. It does not count this intentionally incorrect control as a production
pass.

A separate `--verify-only` process reads the recorded compiler commands,
outputs, source closure, sealed bundle bytes, complete ELF text, native gate
observations, full mapping buffers and ordered journal. It recomputes fixtures
and expected responses without loading a shared library, compiling HIA, calling
native functions or launching a guest. Saved readback verifies historical
observations; it does not count them as new native calls.

Run from the repository root with fresh output directories:

```sh
python3 tools/author_ext2_dir_owned_field_plan.py
make -f tools/ext2_dir_owned_field_plan.mk native-ext2-dir-owned-field-plan \
  EXT2_DIR_FIELD_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  EXT2_DIR_FIELD_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  EXT2_DIR_FIELD_DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler
make -f tools/ext2_dir_owned_field_plan.mk native-ext2-dir-owned-field-plan-verify
```

The native report and the saved replay report contain the exact observed counts
and source identities. Failed output directories are retained; an altered
source closure requires a new native campaign. No guest execution is claimed
for this ordinary host qualification.
