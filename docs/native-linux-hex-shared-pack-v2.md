# Selected shared ordinary hexadecimal nibble/pack graph v2

The exact historical hex-buffer, one-line hex-dump and escape
wrapper modules retain their existing sources, ABI and evidence.
The selected new mutually exclusive source variants preserve
those entry interfaces and use an actual ordinary common
nibble/byte-pack provider:
- linux_hex_buffer_pack_link_v2 replaces private bin2hex nibble
  mapping/stores with the original two-byte pack semantics on
  each real bounded mutable output subview.
- linux_hex_dump_buffer_link_v2 replaces both private nibble
  mapping calls with shared native lower-nibble calls while
  retaining its original partial formatting and truncation rules.
- linux_string_escape_wrappers_hex_link_v3 retains the shared
  escape core and all three header wrappers, replacing both
  private hexadecimal nibble calls with the same native helper.

Do not link any variant together with its historical module. The
exact original ABI metadata and typed import bindings are checked
in the actual seven-module 34-export image. The 15 direct/linked
PLT32 relocations resolve, link is repeatable bytewise, every
missing provider fails link and final binary has zero relocations,
unresolved imports or external dependencies.

The complete previous hex conversion, hex formatting, byte-pack,
escape_mem and three escape header wrapper corpora replay through
this same image: 781,719 native calls, 2,401,821 original C
comparisons, all previous result streams exact. Five old boundary
observations also hold, including zero-capacity/no-access dump
and escape metadata refusal precedence.

The independently compiled wrong shared lower-nibble base changes
only the common pack-provider object; all six other objects remain
byte-identical. Actual bin2hex, hex_dump_to_buffer, and string_escape_mem
outputs diverge from the independent models on the same ab byte.
No source-only or mock assertion substitutes for those actual
consumer calls.

Replay:
```sh
python3 -B tests/linux_hex_shared_pack_graph_native_v2.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Ordinary bounded text helpers only. This is not kernel logging,
production dispatch, cryptographic/timing qualification, or full
Linux acceptance. Original production symbols replaced: zero.
