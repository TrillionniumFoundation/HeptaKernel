# One ordinary native hex/UUID provider graph

The exact previously verified generic HIA hex digit, hex buffer and
UUID/GUID parse objects form a single ordinary x86-64 linked image.
Every source/object pair is pinned to its earlier report and recompiled
twice byte-identically. The hex buffer caller has two actual imports
to the native digit function and the UUID caller has three; the common
provider exports just one implementation. Import/ABI and all five
PLT32 relocation targets are checked before symbolic static linking.
The resulting six-export image is linked twice byte-identically
(with no remaining relocation, dynamic dependency or undefined symbol).

Both complete earlier valid/invalid-text corpora are executed against
the original C references through this same linked graph. 99,494 native
calls, 230,686 original C comparisons, and the two earlier result-stream
hashes reproduce exactly. The hex corpus includes all byte pairs and
172 invalid-digit partial-prefix rows. The UUID corpus includes all
9,216 position/byte substitutions and exact unchanged invalid-text
destinations. All six entry points execute an additional zero/no-access
boundary.

Dropping the one provider fails the common graph link. Replacing it
with the separately compiled wrong-lowercase HIA object while preserving
both consumer object bytes changes both actual hex and UUID operations,
demonstrating shared provider use without a hidden local or libc fallback.

```sh
python3 -B tests/linux_hex_uuid_graph_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report-hex-uuid-graph.json
```

This is ordinary byte-conversion proof, not timing or side-channel
qualification, random UUID generation, kernel production dispatcher,
architecture overrides or full Linux acceptance (HOLD).
