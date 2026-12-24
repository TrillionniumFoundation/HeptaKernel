# Ordinary captured numeric values and offsets

Only two exact generic Linux source text helpers (memparse and
get_option) are selected here. They process caller-owned ordinary
captured bytes and explicit value/offset results. No actual kernel
boot arguments, module options, configuration, permission, device,
or user-pointer path is applied, accessed, or executed.

memparse writes the eight-byte numeric value and returns an explicit
offset into the captured string, corresponding to the original
value and optional end pointer. The original permissive scanner
and all K/M/G/T/P/E case-insensitive shifts, saturation before
unsigned overflow, suffix consumed only after actual preceding
numeric prefix, and suffix offset despite saturation are preserved.
Optional original retptr behavior is tested in C; the candidate
always returns its explicit offset so the caller can ignore it.

get_option returns (next offset << 2) | original 0/1/2/3 status,
with optional result view (zero extent means no result) and exact
eight-byte disjoint caller scratch equivalent to the original
temporary. The original minus-only consumption, int32 low-bit
narrowing including saturation, invalid-text zero output, comma
advance and hyphen range-marker offset retain their exact behavior.
Zero input represents the original null pointer; first NUL returns
before writing or checking result/scratch bytes. The candidate
does not expand or execute a returned range marker.

Both actual selected native wrappers use the shared permissive
simple_number_value provider; get_option also uses existing native
memcpy. The provider source/object identities are exactly pinned
from the previous ordinary linked image. The actual five-module,
14-export native graph has six typed PLT32 relocations, all resolved,
and zero final relocations or unresolved imports.

The exact original Linux C function bodies, simple numeric scan
source and shift-overflow macro are retained. Three actual C builds
(O0/O2, signed and unsigned char) and an independent lexical/integer
model compare 28,512 valid-domain rows, 118,830 original C
comparisons including optional null memparse end-pointer calls.
Original get_option status counts 0/1/2/3 are 5,472/9,833/1,356/753.
Six malformed ordinary views refuse unchanged and two original
null/empty cases return with inaccessible result and scratch.
Compiled wrong K shift and comma status mutants are detected by
actual outputs, leaving all other four native objects unchanged.

Replay:
```sh
python3 -B tests/linux_cmdline_values_native_v1.py --compiler /path/to/compiler-rebuilt-2 --report /path/to/report.json
```

Production dispatch and full Linux acceptance remain HOLD.
