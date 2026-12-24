# Actual original x86 syscall constant inventory: native64, i386, x32

Three genuine compiler profiles consume only independently reconstructed exact
original installed UAPI header archives. Actual -dM -E and -E -P capture the
entire targeted syscall macro namespace; all numeric macros are then compiled
as read-only eight-byte ELF section entries and independently decoded. Every
raw macro dump, expanded source, compiler source/object and decoded value
map is exactly identical on independent cold reproduction.

- x86_64: 387 constants, 386/386 selected common/64 original table rows.
- i386: 463 constants, 462/462 selected i386 original table rows.
- actual -mx32: 376 constants, 375/375 selected common/x32 original table
  rows, including 339 common and all 36 x32-specific rows. Actual target ELF
  machine62/class1 LE; actual __X32_SYSCALL_BIT = 0x40000000. The same numeric
  bit and __NR_read are namespace metadata and a syscall-name constant,
  not a claim of shared implementation.

All 1,223 selected original table rows match actual compiler values.
Actual negative objects from both other original ABI profiles are refused as
x32; an actual genuine x32 section intentionally missing the original common
read row is refused by full source table matching. Raw original tables and
all optional entry fields, preprocessor/ELF values and failure controls are
retained. No target object was executed. Numbers and aliases do not
establish syscall implementations, runtime ABI or kernel/HIA completeness.

Replay: python3 validation/linux-uapi-syscall-constants-x86-20261224/replay.py.
