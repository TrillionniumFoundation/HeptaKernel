# Native HIA reads of visible FS/GS selectors

This separate experimental compiler profile adds `x86.fs.selector.read()` and
`x86.gs.selector.read()`. Each takes no arguments, returns a zero-extended
`u64` selector, and requires the conservative `privilege` effect. Reading a
visible selector is permitted in the ordinary host; this qualification never
loads a selector, reads a base, accesses an MSR, or executes SWAPGS.

The existing kernel compiler and production locks remain unchanged. The new
compiler accepts `hepta.hia.program.kernel-seg.v1` and the original Core v8
forms. It deliberately does not accept the old `kernel-tlb.v1` header: the
original locked producer continues to own that profile. The 35 original
operation fixtures are recompiled using the original producer, then compiled
with only their profile header changed for the new producer. Complete ELF
object equality is required, including the privileged objects that are never
executed by this campaign.

## Reproducible HIA implementation

The complete compiler is committed as
[`src/hia_kernel_segments_compiler.hepta`](../src/hia_kernel_segments_compiler.hepta).
It contains HIA instructions that implement parsing, validation and machine
code emission. Python deterministically authors this source and checks it
against the committed bytes; it does not emit the candidate compiler or its
subject machine code. The first executable is produced by the existing locked
syscall-capture HIA compiler, followed by three native self-compilations with
an empty PATH. All four executables must be identical.

The flat authoring source has 137 functions, 1,911 blocks and 10,033 operations.
The isolated instruction limit is 11,000, matching the capacity of its locked
producer. The 2 MiB scratch extent, 192-function, 2,048-block and
16,000-relocation limits remain unchanged; the derived relocation upper bound
is 15,418. Input and output remain bounded at 1 MiB. This is not a new proof
of the full compiler capacity boundary or arbitrary-program correctness.

The selector lowering emits XOR EAX,EAX followed by MOV AX,FS or MOV AX,GS.
Explicit zeroing avoids reliance on processor-specific upper-bit behavior of
MOV from a segment register. The arithmetic flags are caller-clobbered; the
sequence does not change IF, DF, a selector, a segment base or an MSR.

## Qualification

Run the dedicated workflow or, with the original pinned producers available:

```sh
python3 -I -S -B tools/bootstrap_hia_kernel_segments.py \
  --upstream .toolchain/hepta-kernel \
  --producer build/capture-compiler/compiler-rebuilt-2 \
  --kernel-compiler build/kernel-compiler/compiler-rebuilt-2 \
  --output build/kernel-segments
```

The campaign requires four identical native compiler executables, 35 complete
predecessor object comparisons, deterministic compilation of both new
operations, and 20 malformed-source refusals. GNU as supplies an independent
instruction oracle; it never supplies the HIA implementation. The ordinary
host makes 128 HIA selector reads and 256 separately counted oracle reads.
Both oracle and HIA library text are compared with their complete mapped
text before use, and HIA text is reread after the calls. No subject image is
mutated. All recorded source copies, compiler identities and artifact files
are reread before PASS. The CI receipt separately enforces an empty repository
checkout and exact tracked source blobs.

The experiment manifest freezes the compiler identity and source. A change to
the implementation must update that manifest through a new qualification; the
production kernel and syscall-capture locks are inputs and must not be changed
to accommodate this experiment.

## Remaining TLS integration

A visible selector alone does not establish an authoritative saved task base.
Safe FS/GS selector clearing, preservation of active trusted GS, MSR access
under task ownership, combined snapshot freshness, GET copyout, syscall 158
routing and architectural return are pending. These ordinary reads do not
qualify live TLS installation, an integrated callback stack, guest behavior,
SMP/NMI entry, or Linux arch_prctl compatibility. Runtime qualification remains
false, full HIA rewrite completion remains false, and full Linux acceptance is
**HOLD**.
