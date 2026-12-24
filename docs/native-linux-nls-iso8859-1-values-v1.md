# Ordinary fixed ISO8859-1 codepage value profiles, v1

This is a separately qualified ordinary fixed codepage, generated deterministically using the parameterized pinned single-byte packed HIA generator (the historical CP437 generator/template remains unchanged). The exact original fs/nls/nls_iso8859-1.c has one sparse reverse page, 256 forward and exact native case table entries. The original fixed codepage case mappings are not assumed to equal the default ASCII-only table or host locale. Original noaccess/error-priority and explicit-length comparison are the same fixed table profile shape, but all constants are taken from this exact pinned source. No actual NLS load/init/exit/register, filesystem/device access or generic arbitrary callback is invoked.

Native typed graph has two modules/26 exports and one typed native PLT32 resolved to zero via the exact shared LE16 provider. Exact original source private callbacks and header fixed-table helpers compare against independently parsed original arrays under O0/O2/O3. 135,946 C-valid rows, 407,838 original C comparisons; every plane-0 Unicode value, every original byte mapping and every ordered byte pair, 65,369 original noaccess, six zero-case fallback rows, five malformed adapter refusals; original nonzero forward roundtrip mismatch count 0. Actual compiled wrong packed lower table word diverges while endian provider bytes are unchanged.

    python3 -B tests/linux_nls_singlebyte_native_v1.py --profile iso8859_1 --generate
    python3 -B tests/linux_nls_singlebyte_native_v1.py --profile iso8859_1 --compiler /path/to/qualified-hia-compiler --report /tmp/iso8859-1.json

Two private source functions plus four fixed header-table profiles, not six new original globals. The other reference source CP1251 is pinned for the separate subsequent candidate; this receipt asserts only ISO8859-1. Zero production replacements/full Linux acceptance HOLD.
