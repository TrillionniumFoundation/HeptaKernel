# Separate RF candidate: fixed machine and linked stack proof

The owner caller's separately qualified `kernel-rf` IRQ candidate has a complete
static stack proof against the final `rf-campaign-r4` linked images. The old
497-byte raw gate, old object inspector, old linked checker and their successful
reports retain their exact identities. The new version accepts one fixed RF
compiler and its fixed complete object; it does not admit arbitrary flag masks
or arbitrary raw interrupt code.

## Independent compiler and machine binding

The checker re-reads the seven RF compiler artifacts named by the existing
release lock: the authored source, three compiler executables and B1/B2/B3.
It also binds the lock, original base lock, overlay and bootstrap validator.
The compiler is
`79002b59b2fc6ad16a2a3a450935f9b3e70c1648df6549a88c391bca3cbf50cd`.
The RF source is the unchanged 188-byte `x86_native_kernel_rf_irq.hepta`, SHA256
`60b010a9fe2f62b0a568596cd64f2d58de1dcece068daf219d47214b4cbef6e0`.

Two empty-PATH compilations produced the exact 1,240-byte original object
`ac48554ea22515ea9b1cfc0d2fe45df072a6e0af2a901d6fe46b6fe4c368fa90`.
The 1,176-byte alias object is
`3572ca8058a0606728933cc814cb06f09371cdbc89860c0ce43f7469cba4a2e2`.
The whole **586-byte** machine text is fixed to
`f59831b50da071c998ed97fbadd52bd54e88b96d2c2de0ec1f00b8797c35a77d`.
Its sole public entry begins at offset **24** and spans **562** bytes.

All **37** guard locations and their exact skip-one-UD2 branches are bound.
The allowed saved RFLAGS mask remains exactly **0x10ad7**, with required bit
**2**. The actual stack walk verifies fifteen GPR pushes, both temporary
PUSHF/POP pairs, CALL RAX at text offset **343**, return at **345**, stack switch
at **556**, reversed GPR pops, IRETQ at **582** and sentinel at **584**.
The unexported compiler stub preceding offset 24 is not treated as IRQ entry.

The retained provenance includes every one of the **46** RF refusal receipts,
the original compiler's refusal of the new profile, and all **eight** original
profile pairs with byte-identical complete objects. No compiler or target is
executed by this verification step.

## Final image and stack results

Both final ELF images bind the same frozen caller and complete owner, timer,
initial-restore and RF IRQ object texts. The 197 caller relocations, exact
32-bit and 64-bit setup, export extents, load segments and all allocated bytes
are independently checked. The final ELF32 image SHA256 is
`71ee29867d18c00d3a507edca16f2d127fa48708328231f3b3e89c02a7aa3b8e`.
The full final stack report retains **298** input identities and re-reads them
after analysis.

| Actual path | Maximum bytes | Allocation bytes | Allocation spare |
|---|---:|---:|---:|
| Complete bootstrap | 7,520 | 8,192 | 672 |
| Timer EOI, including external CALL | 1,616 | — | — |
| Initial frame restore, including external CALL | 728 | — | — |
| Ordinary task IRQ and callback | 9,824 | 16,384 | 6,560 |
| Diagnostic PUSH plus IRQ/alignment envelope | 9,840 | 16,384 | 6,544 |

The RF version additionally reserves the eight-byte lower task canary in its
capacity gate. The conservative envelope leaves **6,536 usable bytes above
that canary**. The RF gate's larger instruction encoding changes no live stack
allocation. Owner f19/f21/f26/f27, timer EOI, caller GPR preservation, frame
geometry and lease semantics remain unchanged.

## Mutation controls and retained scope

All **seven** complete copied-image controls pass, covering the two loaded
images, physical load addresses, exact bootstrap stack establishment, callback
push/pop balance, EOI call target and provider inventory. Their r1 images and
observer object are byte-identical to the final r4 inputs; the final proof was
nevertheless executed directly against r4's actual paths.

All **eight** RF provenance controls pass: altered complete flag-mask bytes,
the wrong source profile, corrupted B3, widened recorded flag admission, a
missing recorded guard, missing retained refusal evidence, a missing retained
old-profile object and rejection of RF by the unchanged old checker. Copied
artifacts and report identities are retained. No corrupted compiler, object
or image executes.

The compact JSON files are explicitly publication summaries. They preserve the
full original reports' exact paths, sizes and SHA256 identities; they do not
rewrite original evidence or claim additional runs. `rf-stack-publication.json`
records commands, code identities and the controls-to-final-image byte join.
An independent read-only peer review found no weakening of the machine,
compiler-provenance, loaded-image or stack gates.

Actual CPU/IRQ execution belongs to the separate final guest campaign. These
stack proofs continue to exclude nested faults, NMI, SMI, concurrent CPU stack
use and arbitrary pointer/physical-ownership safety. They preserve
`complete_runtime_stack_qualified: false` and whole-Linux acceptance HOLD.
