# Native copied-value provider closure v6

Extends v5 with three independently qualified copied scalar callers:
IOPS allowance, PMBR classification/last-LBA arithmetic on synthetic bytes,
and positive-domain BPS allowance. The former two relocate to the existing
canonical div_u64 object; the last calls the exact separately qualified wide
math object. There are 20 ordinary ELF objects, 29 defined exports and 15
direct relocations. All three external provider source, Git blob/commit and
object identities are locked; files are explicit external inputs, not
duplicate implementations. No live device, scheduler or kernel access.

Replay the standalone closure with:

    python tests/test_linux_blk_provider_closure_v6_native.py --compiler /path/to/compiler --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/build

The verifier checks exact object/import/export/relocation identity, compiles
same-export wrong semantics for rejection before link, tests missing and
wrong objects, partial multi-export providers, modified caller bytes, and
five actual unresolved-link controls (four shared providers and one single
caller). It links the exact full roster forward and reverse and invokes all
12 buffer-based callers 5,000 times in each link order, comparing against
the independent scoped models. The original C differential tests of each
component remain separately qualified. This is a cross-lane ordinary
copied-value closure, not whole-kernel composition or production acceptance.
