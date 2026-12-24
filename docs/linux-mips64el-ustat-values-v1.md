# MIPS64EL full-width supplied native ustat projection

One new distinct direct native HIA value export. Actual MIPS posix_types.h
overrides daddr_t to long (unlike previous generic x86-64 native narrow
field). Under N64 this is 64 bits, full free-count value and inode fit
the first 16 LE bytes of the 32-byte native record; remaining 16 bytes
zero. The normalized input is two supplied LE64 values, not an actual FS
read. Native inode saturation Kconfig is not selected by actual original
loongson3_defconfig: two cold original Kbuild config outputs byte-identical
SHA c77045107bae2af6a78c794ead8f6ee4239a85de5e32547610b2354bdd5c18cb,
64BIT and O32/N32 enabled. Exact gzip/base64 config retained with lock.
The first two Kbuild attempts refused missing flex and missing m4,
respectively; corrected only existing host tool paths, final original
command and target untouched, no kernel build or boot.

Actual target compiler includes exact MIPS UAPI posix_types/sgidefs/
bitsperlong and generic dependencies under -nostdinc. N64, O32, and
N32 physical C layout asserts; original local value projection O0/O2
and intentional wrong expected bytes under actual target QEMU-user.
N32 compiled type/projection witness does not assert a native kernel
route. Compat native value output matches old exact generic compat/i386
numeric providers; zero new exports counted for those reuse checks.
Old exact x64 native narrower free-count demonstrably differs on 306/356
values. New two actual cold HIA providers, 356 cases per provider, 712 C
records per target profile (native/compat), 12 no-write guards and two
compiled mutants. Two complete independent cold receipts equal.
Physical MIPS HIA HOLD. No actual FS/device/identity/API actions.
Current136 independent, corrected135 active joint; full dynamic79
historical, full current136 HOLD.
