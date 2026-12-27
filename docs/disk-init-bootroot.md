# Direct entry from protected mode

When [rebuilding the compilers](disk-init-faultgate.md), select
`--with-bootroot --with-captureview --with-faultgate`. Run the host test
on the resulting boot compiler.

```sh
python3 -I -S -B tests/test_disk_init_boot_root.py \
    --bootroot-compiler "$OUTPUT/bootroot/compiler-rebuilt-2"
```

In the [native callback build](disk-init-native-callback.md), replace
`--boottail-compiler` with
`--bootroot-compiler "$OUTPUT/bootroot/compiler-rebuilt-2"`. Run both
guest campaigns, their replays and controls. The previous optional and
default paths remain available.

## Transition and stack

The protected-mode far jump at `boot_transfer_site` loads CS 0x18 and
selects the HIA export `native_disk_init_bootflow` directly. There is no
`long64` intermediary. The HIA compiler accepts only the exact four
operands of `bootroot(16,4444160,4195008,192)` in the typed terminal
profile. The export reloads DS, ES and SS with 0x10 and immediately
sets ESP to 0x43d000, zero-extending the aligned stack pointer. It
reads the linked request pointer at 0x4002c0 and adds 192 to reach the
sixteen boot words. The physical layout of the HIA-constructed request,
the two import paths, alignment and stop view offset are independently
verified. No caller must preload RDI.

The stack proof verifies the complete 32-bit prefix and decodes the far
selector and target. The native analyzer checks each of the first seven
instructions and all sixteen loads and spills. The private call still
carries 208 bytes before its return address. Neither the far jump nor the
terminal stop jump pushes a return word. The three existing provider
calls and one terminal stop relocation remain bound to their original
native owners. The original bootflow body is unchanged.

## CPU evidence and scope

PC and Q35 runs check the initial CR0 value in EAX, CS, data selectors,
stack, paging registers and first private call. Physical observations
check the request slot, boot vector and, after successful entry, all
sixteen words copied to the boot stack. Altered selectors, obsolete
transport symbols, damaged bootstrap bytes and changed native entry bytes
are rejected.

This profile retains the 32-bit Multiboot setup and far jump, the
assembly layout of initialized records and the fixed one-BSP conventions.
It removes the remaining 64-bit assembly code on the boot path. Full
Linux acceptance remains on hold.
