# Ordinary native generic Linux UUID/GUID textual parsing

Three native HIA exports implement the pure pinned Linux v7.3.4
`uuid_is_valid`, `uuid_parse` and `guid_parse` semantics.
The source must have at least 36 captured bytes; exactly the first
36 bytes are examined. A trailing NUL is not required and following
bytes are ignored, matching the original C. Format requires hex
digits except '-' at fixed offsets 8, 13, 18 and 23. Original
validity is 1 or 0; malformed capture is 0x8000000000000000.

The parsers take a disjoint mutable destination of at least 16 bytes.
Malformed capture returns the adapter invalid scalar before access.
After complete text validation, success writes the first 16 bytes
and preserves the suffix. Invalid UUID text returns -EINVAL (-22 in
u64 representation) with the entire destination unchanged.
UUID bytes follow textual order; GUID reverses the first 4-byte group
and the next two 2-byte groups, matching the exact original guid_index
table. No random ID generation is implemented or exercised.

The caller actually imports the previously qualified native hex digit
provider three times (validation plus both nibbles in parsing). The
provider source/object hashes are pinned, the actual PLT32 relocation
targets and matching ABI are examined, and an ordinary symbolic static
link resolves all three with no unresolved import, external dependency
or remaining relocation. Missing provider linking must fail. A separately
compiled erroneous lower-case digit provider changes real caller results,
and a separately compiled wrong GUID index implementation changes
destination byte order; both are rejected by the unchanged independent
model and original C.

The test retains exact original lib/uuid.c and include/linux/uuid.h
identities, extracts only uuid_is_valid, __uuid_parse, uuid_parse,
guid_parse, index arrays, and the pinned original hex digit function,
and compiles them with exact original Linux ctype header/table at
O0/O2 signed and unsigned char. It does not compile the kernel random
functions. Independent strict first-36-byte format model and byte-order
construction, all 9,216 position/byte substitutions, valid formats
with and without trailing NUL, suffixes, deterministic synthetic input,
guard pages, exact output canaries, invalid unchanged destination and
malformed capture are tested. Native builds are repeated byte-identically.

```sh
python3 -B tests/linux_uuid_parse_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-uuid.json
```

UUID/GUID random generation, kernel data and type integration,
production call sites, performance, and complete Linux acceptance
remain HOLD.
