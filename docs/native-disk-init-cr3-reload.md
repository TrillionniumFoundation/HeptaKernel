# Native CR3 reload after default init page publication

The default disk-init runtime calls the existing native HIA
`src/x86_cr3_switch.hepta` after fixed init-page publication. The late assembly
CR3 read/write pair is removed. Early 32-bit mode entry still establishes the
initial supervisor root in assembly.

## Contract

The caller supplies actual linked `pml4` as both expected and candidate root,
with conservative physical width 32. This page-aligned root belongs to the
admitted image below 4 MiB and carries no PCID, no-flush or cache-control flags.
The unchanged native owner checks IF, width 32..52, nonzero aligned candidate
within that width, and exact live-CR3 agreement before writing CR3.

| Result | Meaning | CR3 write |
| --- | --- | --- |
| 0 | Candidate installed | Yes |
| 6 | Invalid width or candidate | No |
| 9 | Live CR3 differs from expected | No |
| 16 | IF enabled | No |

The separate 16-byte `paging_reload_state` records call count and full-u64
result. Memory refusals leave it zero; ordinary admitted boots record `[1,0]`.
The full-width status guard precedes device-context initialization and alias
use. A reload refusal stops at phase 2 after page publication, before any
device/DMA/snapshot or userspace activity. This differs from memory refusal.

Active code, stacks and roots remain in unaffected supervisor mappings below
4MiB. All actors must exclude modified aliases throughout publication and
successful reload. This exclusive one-BSP bootstrap does not establish atomic
live PTE updates, PCID handling, global invalidation or SMP shootdown.

## Binding and qualification

The kernel compiler and source body are unchanged. Two empty-PATH compilations
must match; only public ELF symbol `f0` is renamed. Complete native text,
call target, arguments, count and full-width guard are bound in ELF64 and
Multiboot ELF32 through the sealed-object link. Gate32/gate24 remain unchanged.
The composition has 48 objects: 32 ordinary, 8 boot, 8 privileged; 18 external
assembly calls. No unified mixed-profile prelink gate is claimed.

Runtime/process campaigns compare tables, receipts, reload state and live CR3.
An unchanged final CR3 value alone cannot prove invalidation. The separate
`test_x86_cr3_reload.py` first caches supervisor alias page A, changes its PTE
to page B, then requires the native same-root reload to expose B. A compiled
owner with its write omitted must fail that comparison. Safe argument/IF
refusals preserve CR3 and the original cached translation.

```sh
make test-native-cr3-reload \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64
```

`test-disk-init-runtime` and `test-disk-init-process` qualify the default image
with the seven compiler paths in the [build guide](build.md). Outputs must be
fresh. Retained evidence binds each exact source, tool and image separately.
Full Linux acceptance remains **HOLD**.

`make test-disk-init-cr3-refusal` additionally changes only caller arguments
and verifies phase-2 refusal before device publication on both boards.
The [retained checkpoint](../validation/native-disk-init-cr3-reload-20261212/README.md)
contains the complete 42-boot campaign and exact source/image bindings.
