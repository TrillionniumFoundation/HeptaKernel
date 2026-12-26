# Native copied-value provider closure v7

Extends v6 with the independently qualified copied IOC period and margin caller.
The existing IOPS allowance and PMBR classification/last-LBA synthetic
bytes callers still relocate to the existing
canonical div_u64 object; BPS allowance calls the exact separately qualified wide
math object. The new caller imports the existing div64_u64 provider with three real relocations. There are 21 ordinary ELF objects, 30 defined exports and 18
direct relocations. All three external provider source, Git blob/commit and
object identities are locked; files are explicit external inputs, not
duplicate implementations. No live device, scheduler or kernel access.

Replay the standalone closure with:

    python tests/test_linux_blk_provider_closure_v7_native.py --compiler /path/to/compiler --div-u64-provider /path/to/linux_div_u64_scalar_v1.hepta --div64-u64-provider /path/to/linux_math64_div_scalar_v1.hepta --wide-provider /path/to/linux_wide_mul_div_scalar_v1.hepta --build /path/to/build

The verifier checks exact object/import/export/relocation identity, compiles
same-export wrong semantics for rejection before link, tests missing and
wrong objects, partial multi-export providers, modified caller bytes, and
five actual unresolved-link controls (four shared providers and one single
caller). It links the exact full roster forward and reverse and invokes all
13 buffer-based callers 5,000 times in each link order, comparing against
the independent scoped models. The original C differential tests of each
component remain separately qualified. This is a cross-lane ordinary
copied-value closure, not whole-kernel composition or production acceptance.
