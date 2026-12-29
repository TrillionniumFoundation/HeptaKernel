# Original generic zero_bytemask: anonymous scalar value

An independent mathematical macro candidate only. This fills the separate original macro left outside the prior generic word-mask candidate. No actual scan, string, pointer, system memory, security filter, device or other state is used. No actual kernel execution or source replacement.

Pinned original GPL-2.0 header include/asm-generic/word-at-a-time.h defines the LE macro as identity and BE macro as (~1ul << __fls(mask)). The exact generic __fls helper in include/asm-generic/bitops/__fls.h documents the zero input as outside its defined contract. The original function source and macros are included unchanged apart from isolated host include/macro glue.

ABI native_linux_sched_supplied_zero_bytemask_v1(u64 mask,u64 mode,mutbuf output)->u64 effects(write,trap). Modes 0/1 select LE32/LE64 identity and 2/3 BE32/BE64 macro. Width overflow for 32-bit modes, invalid mode, BE zero and any shape other than exact 8-byte output return -22 without writing. LE zero is valid identity. Otherwise output is LE u64 storing the zero-extended original unsigned long value. BE nonzero uses the exact previous #434 zero-based FLS typed provider (including 32-bit mask zero extension) followed by original width-wrapped shift; the output uses the exact #438 LE64 typed provider.

True i386 and LP64 original C macro profiles O0/O2/UBSan trap test both formula branches with the same anonymous scalar inputs. The BE macro is evaluated as integer math, not on a physical big-endian machine. 24,610 profile rows, two cold HIA builds, 24,608 defined-domain FLS calls, all highest-bit positions of both widths, no-write/refusal evidence, compiled same-signature incorrect FLS provider and three compiled arithmetic/mode mutants. The original undefined BE zero is excluded from original C execution and deliberately rejected by HIA; no assertion about accidental generic C zero output is made.

Run:
```
python3 tests/test_linux_sched_supplied_zero_bytemask_v1_native.py \
 --compiler /path/to/compiler --qemu-i386 /path/to/qemu-i386 \
 --source-bundle /path/to/pinned-bundle --build /path/to/empty-output
```
