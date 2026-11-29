# Native generic Linux ioctl command words

This is a pure numeric leaf for the generic encoding used by Linux x86-64.
It turns the pinned UAPI ioctl inventory's bitfield rules into executable
HIA, rather than treating projected source numbers as dispatch support.

The native x86-64 SysV exports accept unsigned 64-bit C ABI arguments:

- `uint64_t linux_ioctl_pack(uint64_t direction, uint64_t type, uint64_t number, uint64_t size)`
  accepts widths 2, 8, 8, 14, respectively. The return value is a zero-extended
  command word; out-of-range fields return `UINT64_MAX` rather than spilling
  into another field. The 32-bit all-ones word is valid and distinguishable.
- `uint64_t linux_ioctl_unpack(uint64_t command)` rejects values above
  `UINT32_MAX` with `UINT64_MAX`. Otherwise it returns four zero-extended 16-bit
  slots, from least to most significant: number, type, size, direction.

The Linux direction flags describe the user's operation: WRITE is 1 (kernel
reads), READ is 2 (kernel writes), and both is 3. This codec accepts all
32-bit patterns numerically; it does not establish that an ioctl exists or
that an encoded size describes a driver buffer. There is no syscall entry,
user pointer access, driver dispatch, legacy command remapping, non-x86
architecture encoding, compat payload translation, or acceptance gate credit.

## Native verification

Use the locked compiler from [build.md](build.md), and obtain
`include/uapi/asm-generic/ioctl.h` from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. A separate C oracle uses the original
Linux macros after verification of the header's SHA-256 and Git blob identity.

```sh
python3 -I -B tests/test_linux_ioctl_word.py \
  --compiler .toolchain/compiler/native-compiler \
  --linux-header /path/to/linux/include/uapi/asm-generic/ioctl.h \
  --report build/linux-ioctl-word-native.json
```

The test compiles twice with empty PATH, compares complete object bytes and
the actual loaded ELF's .text bytes, forbids undefined symbols, and calls both
native HIA exports. Positive coverage includes every type/number pair,
all sizes at each direction, and fixed seeded words. Refusal and four
independently compiled semantic mutation controls catch range and shift errors.
The checked-in report records local component evidence only.
