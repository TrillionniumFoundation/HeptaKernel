# Genuine original UAPI exports for six further target profiles

Actual pinned original headers_install, original upstream read source bindings,
target compiler consuming only exported UAPI headers, and independently
byte-identical cold header/target-object replay all pass.

| original ARCH / actual target | installed | physical | generated | read |
|---|---:|---:|---:|---:|
| parisc64 / PA-RISC64 BE | 992 | 980 | 12 | 3 |
| openrisc / freestanding OR1K BE | 990 | 961 | 29 | 63 |
| nios2 / Nios II LE | 990 | 961 | 29 | 63 |
| microblaze / MicroBlaze LE | 990 | 963 | 27 | 3 |
| csky / CK807 ABI v2 LE | 991 | 961 | 30 | 63 |
| um / native x86_64 LE | 1025 | 1007 | 18 | 0 |

Actual original UML headers target recursively routes HEADER_ARCH to SRCARCH=x86;
its actual installed header tree and target object match the preserved
original x86_64 export. PA-RISC64 uses the physical PA-RISC directory; its
actual export header tree is identical to PA-RISC32, but the target consumer
object differs (ABI width). Actual real wrong-width negative: the original
PA-RISC32 target compiler can consume the PA-RISC64 export but produces
ELF(15,1,2,1), not the required ELF(15,2,2,1). The raw object and actual
prior alias comparison are retained. These aliases add requests but not new
physical UAPI source architecture directories. No runtime ABI/syscall/kernel
execution or HIA rewrite completeness is claimed.

Replay: `python3 validation/linux-uapi-export-evaluated-cross4-20261224/replay.py`.
