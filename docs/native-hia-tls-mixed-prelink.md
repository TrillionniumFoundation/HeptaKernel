# Separate TLS mixed-contract native prelink gate

This checkpoint authors an ordinary HIA verifier for the exact seven-object TLS closure. It does not change the existing ordinary capacity24 gate or treat the 102-object runtime as one ordinary graph. The source generator emits HIA; it does not emit machine code. Native compilation and admission have not yet occurred at this checkpoint.

## Exact closure

The fixed roles are caller, original snapshot, original SET terminal, dual-export arch-prctl planner, original usercopy planner, original anonymous-ownership provider and original raw usercopy transfer. Their contract codes are 9,7,8,1,1,1 and an untyped leaf. The six typed objects contain 17 exact records, with eight external relocation sites across the caller and usercopy planner. Every record is constrained by role, ordinal, symbol name, parameter sequence, result, effect mask, declared call count and contract. Section names, complete metadata layout, symbols and canonical call relocation fields are independently checked.

The native resolver compares typed signatures across the declared contract boundaries, rejects duplicate exports and resolves every declared import. It constructs the actual object dependency graph and requires a complete acyclic order. The raw transfer is a separately bound leaf, never a fabricated typed record.

## Original raw reference

The raw transfer has no .hia metadata. The input tail carries its complete independently selected original98 bytes. The native gate compares every byte and checks the real ELF export, absence of undefined symbols, nonempty relocation sections and typed metadata. The fixed raw name must be the unique global function export. This proves equality to the supplied reference; reference provenance is established by the outer coordinator, which must call the original98 complete build verifier, select the unique original export from its sealed report, bind the original report/index/source identity and seal both candidate and reference. A caller-supplied or self-certified reference is not permitted.

The reference equality check covers the complete ELF, including text. No provider object is loaded or invoked. Any altered ELF in refusal controls is inert buffer data passed only to the ordinary verifier. Real allocated buffers, complete input readback and output/workspace canaries are required for those calls.

## Wire and refusal behavior

The ABI JSON specifies HIATLM01 input, seven contiguous object ranges and an independent reference tail. Every object is at most 1 MiB; the complete input is at most 16 MiB. Output is 256 bytes and private workspace is 65,536 bytes. The output remains untouched for every nonzero result. Successful output reports seven objects, 17 typed records, eight relocations and seven topology entries; the unused bytes are zero. The native status must be checked before the output can authorize linking.

The original authoring bounds remain 128 functions, 1,536 blocks, 8,192 operations and 16 block parameters. The full emitted HIA source and authoring document must be retained, compiled twice by the original qualified Core compiler with empty PATH, and checked as identical before the verifier can be loaded. The native verifier's complete loaded text and complete closed stack must also be bound. Nothing in this source checkpoint grants those observations.

## Integration still required

The final coordinator must require an actual native-gate receipt independently of the structural 102-object link report, then bind all original object/text/metadata bytes to both final ELFs. The gate does not prove current-task physical ownership, callback correctness or whole-image stacks. Existing boot, fault, IRQ and syscall proofs and the original regression matrix remain required under the unchanged fixed budgets and 3x+4096 policy.

A separate source conflict also remains: the old timer IRQ owner requires user GS zero, whereas SET_GS admits nonzero values. A future explicit timer/GS owner interface is needed; this gate must not be used to claim nonzero-GS runtime correctness or default syscall158 qualification. Full Linux acceptance remains HOLD.
