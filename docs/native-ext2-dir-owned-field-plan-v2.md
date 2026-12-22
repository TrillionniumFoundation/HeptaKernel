# Ordinary directory field plan v2

`native_ext2_dir_owned_field_plan_v2` adds a checked predecessor from the prior
batch to the ordinary six-field directory write planner. It addresses the
specific boundary where record zero of a later batch must first update the
previous batch's last record `d_off`. It returns a plan; it does not perform
user stores, final `d_off` patching, OFD commits, outer-call aggregation or
architectural publication. The existing v1 planner and count-budget sources
remain separate and unchanged.

The Disjoint-v1 export has `stage:readbuf`, `slots:readbuf`, `plan:mutbuf`, exactly
4096, 264192 and 320 bytes. Its sole ABI record has parameter codes `[6,6,7]`,
six register words, result code 1 (`u64`), effect mask 14 and contract 1. There
are four HIA functions, no imports and no external relocations. The three
complete `fp_load`, `fp_get` and `fp_put` function bodies are copied byte for
byte from the pinned v1 HIA source, including their original SSA names.

## Immutable request and versioned response

Every word is a little-endian unsigned 64-bit value. All request bytes 0..63
remain unchanged on both success and refusal.

| Offset | Request |
| --- | --- |
| 0 | Selected record index |
| 8 | Complete emitted byte count, 1..4096 |
| 16 | Complete emitted record count, 1..64 |
| 24 | First live filesystem cookie, below 1 MiB |
| 32 | User address of this batch's first record |
| 40 | External previous record's absolute user address |
| 48 | External previous record's aligned `d_reclen` |
| 56 | Continuation flag, exactly 0 or 1 |

Flag 0 requires words 40 and 48 to be zero. The complete six descriptors then
equal the v1 descriptors for the same candidate and user base. The v2 response
uses `DIRFLD02` and an absolute previous address, so callers must use the v2
response interpretation.

Flag 1 requires the preceding length to be 24..280 and divisible by eight.
Unsigned addition must not overflow, and `previous_address + previous_reclen`
must equal the user base at offset 32. This condition is required even when the
selected record is later in the batch. Record zero uses the external
predecessor; every later record uses the preceding record derived from this
batch's validated record lengths. There is no pointer-alignment requirement.

| Offset | Response |
| --- | --- |
| 64 | Selected record's byte offset within this stage |
| 72 | Selected aligned record length |
| 80 | Selected name length |
| 88 | Absolute previous record address |
| 96 | Current filesystem cookie |
| 104 | Numeric envelope start, equal to offset 88 |
| 112 | Envelope byte length through the selected aligned record end |
| 120 | ASCII `DIRFLD02` |
| 128..319 | Six descriptors, 32 bytes each |

Each descriptor is `(user_address, length, source_kind, value_or_stage_offset)`.
Source kind 0 supplies an inline little-endian value; kind 1 supplies a slice of
the stage. Their order remains previous `d_off`, inode, record length, type,
trailing name NUL, then name body. The previous `d_off` descriptor targets
`previous_address + 8`. Its cookie is `first_live` for selected record zero and
the preceding snapshot cookie for later records. Output byte counts are never
used as filesystem cookies. Padding is not a descriptor.

The numeric envelope starts at the selected predecessor and ends at the
selected record's aligned end. The batch base must be below `2^47`; the
exclusive envelope end may equal `2^47`. Admitted nonwrapping adjacency proves
that an external predecessor is also below that limit. The planner does not
dereference or check mappings for these addresses. Page-edge test values
exercise arithmetic only, and the envelope does not require its padding bytes
to be mapped by a later usercopy implementation.

## Admission order and no-write refusals

The planner returns unsigned encodings of these errors before writing any root:

1. `-EINVAL`: wrong root shape, invalid request, nonboolean continuation flag,
   dirty initial-mode extension, invalid preceding length, nonadjacency or
   overflowing predecessor addition.
2. `-EIO`: complete candidate/snapshot inconsistency. Validation includes all
   emitted records, including records after the selected one.
3. `-EFAULT`: invalid canonical numeric user envelope after candidate validation.

The candidate rules are unchanged: exact total length and count; nonzero
32-bit inodes; increasing cookies bounded by 1 MiB; names of 1..255 bytes;
full type flags in 0..15; zero snapshot reserved words; matching stage headers,
name bytes and both trailing NUL bytes. Embedded NUL is admitted and slash is
rejected. Unused snapshot slots, stage padding and bytes after the batch are
preserved without becoming candidate fields.

Success returns zero, preserves the two read roots and all 64 request bytes,
and replaces the complete 256-byte response. This does not make the response
an architectural publication mechanism. A future protected caller must bind
the predecessor metadata, immutable candidate and actual OFD authority.

## Bounded ordinary qualification

The independent reference module imports no HIA author or compiler. It derives
the complete plan and all three resulting roots from record bytes and unsigned
request words. The v1 reference is used only for an explicit initial-mode
relation: every successful v1 response differs at the versioned words 88 and
120, with all descriptor bytes equal; v1 refusals remain no-write refusals.

The full model check contains 35026 cases: 929 v1 relations, 33660 seam
combinations covering every name length 1..255 and all 33 admitted predecessor
lengths at four numeric boundaries, 301 predecessor-length admission checks,
128 focused native-case predictions and eight retained-history predictions.
These model checks are reported separately from actual native entries.

The native campaign uses 128 focused cases plus eight calls in three retained
histories. The 65-record history crosses one 64-slot boundary; the 129-record
history crosses two and checks a later record within the middle batch. A third
history carries a 280-byte predecessor. At each retained step the actual
previous native output supplies the predecessor address/length and the bound
read-root cookie. The observer and saved reader both check that continuation;
predicted response bytes are not fed into later actual calls.

Read roots are mapped read-only, every root ends at an inaccessible page, and
the complete accessible mappings and leading canaries are compared and saved.
The plan's numeric user addresses are never touched. The expected full native
campaign has two actual Disjoint compilations, one actual Core compilation of
the unchanged prelink gate, one native gate call and 136 subject calls. No
source mutation control, provider replacement or guest is executed.

The admitted object is linked from the same sealed bytes. Checks cover its
sole ABI record, absence of external imports/relocations, the entire object
text, entire linked text, complete loaded text before/after the campaign,
compiler process statuses and full output bytes. Source inputs and a recursive
closure of project Python imports are copied into the evidence directory.
Compiler distributions and host tool identities remain explicit external
prerequisites.

`--verify-only` reconstructs the model and complete buffers from saved files,
checks retained command/process evidence, admission output, ELF identities,
all source snapshots, canaries and ordered actual-output continuation. It does
not compile HIA, load a native library, call an entry point or launch a guest.
The original report and artifact inventory are reread unchanged.

Run with fresh directories and the qualified compiler paths:

```sh
python3 tools/author_ext2_dir_owned_field_plan_v2.py
make -f tools/ext2_dir_owned_field_plan_v2.mk native-ext2-dir-owned-field-plan-v2 \
  EXT2_DIR_FIELD_V2_CORE_COMPILER=/path/to/core/native-compiler-rebuilt-2 \
  EXT2_DIR_FIELD_V2_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  EXT2_DIR_FIELD_V2_DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler
make -f tools/ext2_dir_owned_field_plan_v2.mk native-ext2-dir-owned-field-plan-v2-verify
```

The resulting reports establish the actual counts and source/object identities.
Failed generations remain separate. This component keeps
`default_runtime_integrated=false`, `exact_user_fault_footprint_qualified=false`
and `full_linux_acceptance=HOLD`.
