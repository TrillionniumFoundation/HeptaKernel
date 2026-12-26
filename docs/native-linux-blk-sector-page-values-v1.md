# Explicit copied sectors to capped page-number arithmetic

The isolated original pure scalar function counts pages by rounding a
supplied sector count up to the declared page size and applying a
numeric cap. The seven complete original source paths and Git blobs
are verified at the pinned public Linux commit. Exact extracted
function, constants, LP64 rounding macro and underlying same-type
comparison are retained. In the fixture, the original compile-time
min type-check wrapper is projected onto the exact primitive compare
because both operands are side-effect-free sector_t values.
The three declared ordinary synthetic PAGE_SHIFT profiles are
12, 14 and 16; all other profile inputs are explicitly refused
before division. No actual page configuration is changed.

The original numerator expression wraps in u64 prior to unsigned
division, including near the maximum u64. This behavior is retained,
even though the numeric result may be zero at sector count zero or
very near wrap. It is not silently forced to at least one or rewritten
as overflow-avoiding mathematical ceil. The count is capped at 256;
the invalid-profile sentinel (all-ones u32) is distinct. Canonical
#442 div64 is called through one actual typed PLT32 relocation.

91,689 copied scalar rows agree with original C O0/O2/UBSan in each
declared profile, independent model and two byte-identical cold ELF
sets linked in opposite order. 165 near-wrap zeros, 48,513 cap
selections, 88,138 nonexact rounding inputs, 54 invalid profile
refusals per native link, true missing provider, compiled wrong
provider and two caller mutations plus typed mismatch are retained.

    python tests/test_linux_blk_sector_page_values_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build --provider /path/linux_math64_div_scalar_v1.hepta

No actual allocation, page writes, real operations, kernel integration,
or device access.
