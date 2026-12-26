# Linux x86_64 compat sysinfo scalar projection (candidate v1)

Independent native HIA implementation of the **value** portion of the original
Linux sysinfo computation at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It performs neither acquisition nor
copy_to_user, live syscalls, user-address validation, task access, policy,
permission checks or dispatch. The default kernel path is unchanged.

Input is a 112-byte little-endian LP64 native `struct sysinfo` value image
before the native memory scaling phase: uptime and loads already computed,
memory fields in page units, procs already narrowed, mem_unit=4096. This is a
fixed x86 4KiB-page contract, based on the original x86 Kconfig selection,
PAGE_SHIFT/PAGE_SIZE definitions and si_meminfo assignment. Other units are
rejected (including one, since one is the **possible output** of the original
native scaling phase, not the required initial page unit). Input padding is
ignored. No physical relationship among supplied numerical fields is assumed;
all u64 memory bit patterns are accepted so wrap and narrowing are tested.

Output: exact 64-byte compat_sysinfo struct value, with uptime and loads
narrowed to 32-bit bit patterns, eight memory fields narrowed after the original
scaling logic, procs preserved at its native u16 width, mem_unit either one or
4096, explicit and trailing padding zero. Invalid lengths or input unit
return unsigned -22, with output entirely unchanged.

## Original overflow and compat semantics

The original Linux native stage adds totalram and totalswap modulo unsigned
long, detects wrap, and iteratively doubles the sum for the 12 page shift bits.
The HIA eligibility check is equivalent: no addition wrap and sum <=
(2^64-1)>>12. When eligible, each memory field is shifted left by 12 with
unsigned wrapping and the output unit becomes one. The subsequent original
compat stage checks upper32 of *totalram or totalswap*, not each memory field.
If that condition holds when native scaling selected one, all already shifted
memory fields shift right by 12 and mem_unit returns to 4096. Otherwise the
original record values remain in the corresponding unit. Finally, original
compat assignments narrow fields and the original memset ensures zero padding.

The test uses exact C fragments extracted from the pinned original sys.c and
the actual native and compat structs. GCC -O0 and -O2 both independently match
the HIA output and a literal stepwise Python unsigned model. Compiler asserts
112/64 native/compat layouts and field offsets. Two cold HIA builds, all
13,344 comparisons and 48 no-write guard cases per build, four compilable
mutants and source pin refusal are captured in the local receipt.

The final compat output can mask internal native-stage differences: an
attempted one-unit mutation of the native scaling sum limit at (2^64-1)>>12
was observationally equivalent in this output domain, since the subsequent
downscale and narrowing erase the lost upper bits. It was not counted as a
detectable negative. A different, observable sum-limit mutation is used.
This receipt does not qualify a separately observable native sysinfo record
or a live syscall.

## Reproduce

Use exact upstream source and the SHA-pinned ordinary HIA disjoint compiler.
The source lock identifies the eight original files; no external runtime,
privileged execution or data acquisition is required.

```sh
python3 tools/author_linux_compat_sysinfo_v1.py --linux-root /path/to/pinned-linux --output /tmp/sysinfo.hepta
cmp src/linux_compat_sysinfo_v1.hepta /tmp/sysinfo.hepta
python3 tests/test_linux_compat_sysinfo_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --build /tmp/sysinfo-qualification
```

Receipt: `compatibility/linux-compat-sysinfo-v1-local-receipt.json`.
