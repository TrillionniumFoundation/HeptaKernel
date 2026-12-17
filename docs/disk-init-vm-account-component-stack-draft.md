# Draft: five component stack roots in the 98-object analysis graph

This is a source preparation package. Neither script has been invoked.
No objdump process, Analyzer execution, HIA interpreter, compiler, linker,
native entry, provider, native prelink, library or guest has run in this work.

The two scripts derive from the original 96-object stack observation:
`inspect_disk_init_brk_mlock_text.py` at blob
`372a52ea7fe5568f79c6f4d257f400ff89feaa0c`, and
`check_disk_init_brk_mlock_component_stack.py` at blob
`77f8f4b7359234c94e7aad50018cbb72c123d889`.
The original files remain unchanged.

## Two separate operations

The planned objdump observer permits one original
`/usr/bin/x86_64-linux-gnu-objdump` read, with the unchanged
`-d -z -w -M intel --insn-width=16 --section=.text` arguments. It binds the
new image and the tool SHA256
`96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`.
It saves the original image, tool, observer and complete stdout/stderr.
It never enters the image.

The separate stack checker consumes that one saved observation. It starts
no tool process. Its `load_original_model` body is byte-identical to the
original 96-object checker, including same-byte Python loading and the
original Analyzer AST subset. The fixed identities remain:

| Input | Git blob |
|---|---|
| Original views stack helper | `6e9e75f1a4e3293e481e36c28636c350fd8a39bc` |
| Original stack Analyzer | `21dc285a6edaff200e0207a59ad6c95a097646c6` |
| Original synchronous policy | `69d99ca24efd3b8eae23675a713657bfe5342869` |

The policy remains `3 * (component bound + 8) + 4096`. Boot capacity is
65,536 bytes and syscall capacity is 262,144 bytes. The additional eight
bytes represent one incoming CALL return address; the real caller's own
stack debt, interrupts, exceptions and complete architectural return path
remain excluded.

## Exact graph and root binding

The predecessor is the complete original 96-object graph, report SHA256
`f1efe0450d0ff249ac4dfca9f58602a7a0938c73cfdcddbba8c654690895bf71`
and independent review SHA256
`bf7c30a12724f97cf3c7fc9ac5e883e6cc178e9374d64c92944573b648928154`.
The new graph must retain all 96 rows, in order, with identical label,
object, text, exports and metadata fields, and append exactly two original
accounting objects. The graph must contain 98 objects, 109 exports,
93 typed import records and 130 external CALL relocations.

The five requested exports are:

- `native_disk_init_brk_mlock_admission`
- `native_disk_init_brk_mlock_syscall`
- `native_linux_may_expand_vm`
- `native_linux_vm_stat_account_shadow_disabled`
- `native_linux_vm_stat_account_shadow_enabled`

The accounting compile report is fixed to SHA256
`de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad`.
The original disabled object is fixed to
`e34d64c8e895ff805659440eb635fa98bbddd233a145dd6fe0070b6becce657b`;
the original enabled object is fixed to
`8963d4b436b9943d8e44a79f7e040d3017f879c651f1d1223a33365552db5480`.
These constants are input identities supplied for the future readback;
this source package does not rerun or requalify compilation.

The checker reads the new 98-object image, both symbol tables, every
original object and all metadata. It recomputes every original object base,
export extent, whole text and declared four-byte CALL operand. It requires
all 130 relocations to agree with the recorded new link and the complete
original objdump bytes. No old linked address is reused.

## Complete original analysis function retained

Nine complete functions of the stack checker are unchanged in both AST and
source bytes, including `parse_elf`, `actual_relocations`,
`load_original_model` and the complete `analyze_roots` function.
Only `verify_link`, `read_disassembly` and `main` change. The objdump
observer retains its three helper functions unchanged and changes only
`main` and the image/schema constants.

The retained `analyze_roots` has a historical three-root comment and the
field `all_96_objects_byte_bound`. The function actually iterates the
verified entry-address map; this map now has exactly five members. The old
boolean is true for the retained 96-object subset. The new `main` requires
five roots and adds `all_98_objects_byte_bound` and
`retained_original_96_subset_byte_bound`. No original stack-state rule,
instruction allowlist, CALL accounting, merge rule, recursion rejection or
margin rule changes.

Every decoded UD2 remains an explicit synchronous trap boundary. All text
is decoded and bound; only the requested reachable closures are stack
analyzed. The original Analyzer still refuses unknown or indirect controls
when a requested root reaches them. Unsupported controls elsewhere in the
complete retained graph remain recorded outside those closures.

## Final identities still required

The draft file names end in `.py.in`. The objdump observer refuses before
creating output unless its image pin is a complete SHA256. The stack
checker similarly refuses while any of these identities remains unfrozen:

| Constant | Required original evidence |
|---|---|
| `LINK_REPORT_SHA` | Actual complete 98-object graph/link report |
| `LINK_REVIEW_SHA` | Independent review of that exact report and image |
| `IMAGE_SHA` | Actual new entry-zero linked analysis image |
| `LINK_DRIVER_BLOB` | Final reviewed 98-object link script |
| `INSPECTOR_BLOB` | Final image-pinned objdump observer source |
| `INSPECTION_REPORT_SHA` | Actual single objdump observation report |

The stack CLI adds `--link-review`. That review must bind the exact new
report and declare PASS, no blocking findings, 98 objects, 109 exports,
93 typed imports and 130 CALL relocations. Its raw SHA is fixed separately.
The compiled-object independent review remains a complete retained snapshot
bound by the fixed new link report.

Final source bytes and the six actual pins require review after the evidence
exists. No second objdump, link or compilation is implied by this package.

Both accounting profiles are alternative numeric snapshot exports. Their
presence in one static image neither selects the runtime shadow-stack
configuration nor invokes both as updates to one MM. Live counter capture,
publication, current-task authority, ownership, physical heap operations,
whole runtime stack and full Linux acceptance remain unqualified.
