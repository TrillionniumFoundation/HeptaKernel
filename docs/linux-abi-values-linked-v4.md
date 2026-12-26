# Unified original ABI values provider replay v4 (60 exports)

This independently extends the historical 40-, 46- and 56-export provider
qualifications, whose source locks, receipts and tests remain unchanged.
Fixed source head `249da723b4c6dda68e73fe7506e8dbf01abd1a3c`.
Two new exact native objects add three statx exports and one compat_stat
export. All twelve previously independently qualified objects physically
link into one ordinary shared native ELF provider with 60 unique public
exports, no extra/missing symbols or shared dependency entries. Each object
matches its original prior exact Git/SHA identity. Two cold separately
compiled/linked providers are byte-identical.

The manifest fixes 65 repository source/author/test/receipt files and 56
distinct original Linux files, plus the three historical composite lock
identities. The original status-only rusage who export retains its
actual two-argument read-only signature. The added statx projection takes
only explicit already mapped IDs; the new compat_stat has exact original
CONFIG_UID16 off/on C witnesses and explicitly supplied fallback words.
No identity mapping or live config is computed or read.

All twelve complete original suites rerun through the actual common native
provider, changing only their positive native function loader. Original C
references, generated tables, signed model, actual ELF32 C witness execution
under pinned QEMU user mode, true compilable mutants and guards are retained.
All twelve transcript hashes and all corresponding receipt fields agree
with previous scopes, other than the intended changed pair-only shared ELF
identity in the two historical pair-link tests. The same exact original test
vectors are used, not an aggregate substitute.

Per provider: 305,192 previous original case groups, plus statx 5,610 and
compat_stat 4,484, giving 315,286 summed original test groups and 1,204
buffer/content-independent no-write guards. These are original group sums,
not mutually unique inputs, implemented syscalls or default-runtime coverage.
Statx includes 1,312 request refusals; compat_stat includes 1,026 original
EOVERFLOW cases. The seven additional wrong-source/tool/provider actual
negative controls are retained, including same-60-symbol compiled wrong
provider with differing bytes and x32 boundary behavior. No real task,
FS/device, clock/timer, identity/namespace/config access, permissions, actual
usercopy or live syscall dispatch is added. Actual ILP32 C execution is
QEMU user mode, not a physical i386 claim.

```sh
python3 tests/test_linux_abi_values_linked_v4_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/abi-linked-v4-qualification
```

Actual receipt: `compatibility/linux-abi-values-linked-v4-local-receipt.json`.
