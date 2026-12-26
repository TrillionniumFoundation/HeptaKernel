# 122 ordinary copied ABI values: exact internal link and new-suite replay

Two cold x86-64 HIA object sets (39 objects each) link byte-identically into
a 537,152-byte provider, SHA256
`fdb6c964bf36b48f6cd5dc13e3b9f8ed0456d983645b38e26283bba193fa6480`.
Both physically reconstruct the prior 119-symbol archive and match its
provider and 36 object identities. Historical v17 and earlier gates remain
unchanged.

Every defined global symbol is checked by exact unique ownership. Ordinary
objects remain undefined-symbol-free. Two reviewed wrappers alone permit
one exact typed import apiece: SPARC64 statfs32 -> the existing
`native_linux_statfs_compat32_v1` object; SPARC64 statfs64 -> the existing
`native_linux_statfs_s390x_values_v1` object. Their actual nm symbols,
source signature, owner and old object fingerprints must agree before link.
The final link still requires --no-undefined and rejects dependencies; the
final ELF is independently inspected for every export and no unresolved
symbols. Actual negative controls: omit each new object, omit either exact
dependency (real ld errors), and bind either import to a wrong exact owner.

The unchanged original three C/ELF/QEMU/value/guard/mutant suites used
both complete providers: 1232 MIPS64 compat reverse/forward, 657 SPARC64
compat32, 657 SPARC64 compat64 cases per provider. O32/N32/N64 original UAPI
headers, original C O0/O2 and intentional negative controls remain in the
same tests. Actual receipts match the standalone receipts with only the
provider identity replaced. All generated member archives were reread and
their member identities checked. Maximum guarded build bytes 6,503,577,
below 15MiB; retained bytes 5,119,664. Single outer execution; two actual
cold providers. Old 36 suites not dynamically rerun. 122 joint/independent
exports; historical complete dynamic replay 79; full 122 dynamic
qualification remains HOLD. No actual system API access or default dispatch
change; all projections operate on supplied numerical values. Physical
non-x86 target HIA remains unqualified.

Reproduction: run `tests/test_linux_abi_values_linked_v18_light_native.py --help`
and supply the exact HIA compiler, prior i386 emulator identity, MIPS/SPARC
cross tools and original Linux source roots; new source locks additionally
enforce exact target tool/source identity. Use an empty build directory with
at least 5GiB and 70k available inodes; the test enforces the scoped 15MiB
artifact budget. Historical receipts remain immutable.
