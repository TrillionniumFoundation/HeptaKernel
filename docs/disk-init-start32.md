# HIA protected-mode startup

Select `--with-start32 --with-bootroot --with-captureview --with-faultgate`
when [rebuilding the compilers](disk-init-faultgate.md). Check the native
startup compiler on the host.

```sh
python3 -I -S -B tests/test_disk_init_start32.py \
    --start32-compiler "$OUTPUT/start32/compiler-rebuilt-2"
```

Add `--start32-compiler "$OUTPUT/start32/compiler-rebuilt-2"` to the
[direct long-mode build](disk-init-bootroot.md). The normal and
distinct-register campaigns and their replays use the new CPU checks
automatically. Omitting the option retains the earlier startup.

## Selected object

The HIA source declares one Multiboot request, the initial GDT, segment
selectors, paging masks, stack, table root and long-mode destination.
The compiler accepts the exact operands of contract 36 and emits an
ELF64 relocatable object containing 96 bytes of **i386** code. Its
`_start` function is linked first in `.text.boot`. The kernel still
boots through its ELF32 Multiboot image.

The object emits seven absolute 32-bit relocations. The two Multiboot
stores resolve to the request and its second slot. The remaining
addresses name the initial GDT descriptor, protected-mode continuation,
stack top, PML4 and native HIA long-mode export. The host test links
three real layouts and compares each result with the relocation model
and independent stack decoder. No privileged code executes on the host.

The stack analyzer accounts for this separate architecture object with
no stack accesses before the long-mode transfer. The normal native
region count covers the existing 64-bit providers. The image and replay
checks require the matching startup object, symbol bindings, metadata,
loaded bytes and exact pair of ELF images. The layout object's only
nonempty executable section contains the HIA-generated trap bytes.
The assembler still places the data, storage declarations and trap
labels.

## CPU checks

The trace filter covers the entire 32-bit prefix. Ten TCG blocks per
boot track the Multiboot magic and info pointer, GDT load, selectors,
interrupt shadow after loading SS, stack installation, CR4.PAE, CR3,
EFER, CR0 and the final far jump. In the trace records the common RIP
field holds the zero-extended EIP for these ten blocks. They are excluded
from native call counts. PC and Q35 controls independently change the
observed register values and remove each block. These checks are tied to
the pinned QEMU, machine settings and one-BSP layout. They do not qualify
a general Multiboot loader or full Linux compatibility.
