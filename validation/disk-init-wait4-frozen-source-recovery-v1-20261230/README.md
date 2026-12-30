# Restore the exact wait4 runtime101 source domain

Two hosted checks at `44cb16dbd6005a10b0b816fb2a65ee55f3df9544` stopped before
native execution because current shared Python helpers no longer matched the
original runtime101 source pins:

- [Source-contract run 52777993756](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52777993756), job 163359320882.
- [Native admission run 52777994407](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52777994407), job 163361179481.

The first reported mismatch was `disk_init_callback_finish_build_support.py`:
14,396 current bytes versus 15,079 required original bytes. The complete check
identified seven helpers whose import-discovery implementation had changed.

The repair retains seven complete originals from commit
`0956416dfd9789696ed1ccac06ba23f29cd96f2f`, totaling 103,626 bytes. Their fixed
[provenance manifest](../../tests/fixtures/disk_init_wait4_nochild_original_sources/manifest.json)
binds bytes, SHA256 and Git blobs to the existing 554-file closure. Together with
the earlier original Make fragment, exactly eight source paths are remapped.
The materializer checks every original input before creating its destination.
The current seven build helpers continue unchanged.

The production Python AST differs only in the `FROZEN_SOURCE_FIXTURES` literal;
all functions, compiler profiles, execution stages, result counters and admission
rules are unchanged. The original closure digest remains
`aa96c6aa3f498bd7c658261ca3160e4ad5f33e49464332169f930eea6fcc2fc6`.

The first local checks after the repair passed:

| Check | Result | Duration |
| --- | --- | --- |
| Complete source integration | 6 tests passed | 5.795458826 s |
| CI source/admission/archive controls | 20 tests passed | 28.868954841 s |
| Same-length mutation of each retained fixture | All 8 rejected before copying | Included above |

The original guest-source binding is exercised in isolated Python processes,
including its missing separately pinned stimulus and successful restored-input
cases. These checks run no HIA/C target or guest and do not reproduce the native
candidate campaign. The deliberately failing logged Python control remains an
expected test of failure retention. Hosted native acceptance still requires the
complete original execution and saved-replay gates.

Commands, process results, complete stdout/stderr, source identities and unchanged
current-helper identities are retained beside this file. The production default,
coverage ledger, long-running desktop memory campaign and qualified bitmap
sources are unchanged.
