# Ordinary SYSCALL return stack proof

The new [checker](../tools/check_disk_init_syscall_return_stack.py) covers the
ordinary successful return from the fixed x86-64 disk-init syscall callback.
Its [policy](../compatibility/disk-init-syscall-return-stack-abi.json) binds the
existing callback assembly, capture backend, capture lock and terminal-exit
checker by complete SHA-256.

The current delivery is **source only**. Python parsing, objdump decoding and
this checker's acceptance of an actual image have not been observed. No
privileged instruction, native subject or guest has been executed for this
delivery. The checker is an additional host validation tool.

## Complete image admission

The public qualification entry first calls the current runtime verifier. It
then invokes the original terminal-exit/fail-stop proof on that same image.
That proof binds every original native object, every resolved direct call,
both linked images, the physical roots, the capture compiler release and the
complete reachable native stack graph.

The extension requires the HIA callback observer and HIA exit publisher
variants. Its original proof is kept in the result in its own scope. All
original object identities, complete image bytes, source receipts, decoder
and interpreter identities are checked again before the new result returns.

An image containing a newly adopted bridge must pass its own complete
runtime verification and call-graph analysis. A source-level estimate or the
margin from a previous bridge cannot supply the candidate's machine bound.
The current wait4 standalone fixture does not provide this whole image.

## Successful callback branch

The original status-16 terminal selection and nonzero refusal selection are
already bound by the parent proof. Starting at the successful fall-through,
the extension reconstructs and compares every byte through the callback's
RET in both images:

1. Publish phase 13 in the existing runtime root.
2. Read the full saved RAX from the captured frame and publish the result.
3. Increment the existing return counter.
4. Publish the current captured-frame pointer and phase 11.
5. Release the eight alignment bytes, restore all six callee-saved registers
   in reverse order and return to the exact native capture continuation.

The complete sequence is 76 bytes under the pinned assembly. Its final byte
must immediately precede the existing terminal-exit label. Each emitted part
must also be one complete instruction in the actual decoded stream.

The inherited callback checkpoint has 224 bytes of kernel stack debt.
Removing eight alignment bytes, six saved words and the RET word yields
160 bytes, precisely the original captured frame. The semantics of the
trusted observer's captured-frame slot and the admitted callees' preservation
of their caller remain explicit contract assumptions.

## Native capture continuation

The checker consumes the entire post-callback frame validation using the
original cursor and guard definitions. All 15 guards must retain their
bounded UD2 refusal branches. The temporary flags push reaches 168 bytes;
the guard path restores the 160-byte capture debt.

After the validated frame is selected, the checker verifies all fifteen
GPR pops in the exact reverse capture order. These consume 120 bytes, leaving
the five-word architectural frame. It then requires the exact SWAPGS and
64-bit IRET encoding and the original unreachable trailing UD2.

The end must agree with the complete exported capture-function size in
both images, and the entire span must remain inside the released capture
text. The parent proof already binds that complete text to the original
native object and compiler lock.

For a successful legacy 64-bit IRET, the saved items are RIP, CS, RFLAGS,
RSP and SS, eight bytes each. Consuming those 40 bytes leaves no unconsumed
kernel frame. The instruction loads the saved **user** RSP; the model does
not equate the resulting architectural RSP to the kernel stack top.
The architectural facts are described by AMD's
[Volume 1, section 3.7.10.3](https://docs.amd.com/api/khub/documents/sfvvekC9mDflu6vd3R0NXA/content)
and [Volume 2, section 2.6.4](https://www.amd.com/content/dam/amd/en/documents/processor-tech-docs/programmer-references/24593.pdf).
Official publisher search excerpts were available during source review;
the full PDFs were not retrievable in that tool session.

## Bound and result scope

The extension adds the callback-unwind peak and post-callback capture peak
to the parent proof's complete component bounds. It recomputes:

~~~text
required_stack_bytes = 3 * maximum_stack_bytes + 4096
required_stack_bytes <= 262144
~~~

The source policy fixes all three constants. The result records the actual
candidate-specific maximum and remaining policy margin. It retains the
parent proof and the exact return-path instructions, guards and whole-span
identity for review.

The static proof assumes the fixed single-BSP entry contracts, exclusive
ownership, admitted mappings, valid user descriptors, and the current
legacy entry with FRED and CET shadow-stack transitions disabled. NMI,
machine check, nested entry, SMP and further exceptions remain outside
this scope.

A successful saved-image analysis sets ordinary_return_stack_analyzed.
Actual ordinary-user-return qualification, runtime qualification and guest
execution remain separate fields and remain false/zero here. This result
does not close the whole Linux rewrite or target-language-purity gate.

## Interface

A future independently admitted data-check run can use:

~~~sh
python3 tools/check_disk_init_syscall_return_stack.py \
  --runtime-report /absolute/original/runtime-report.json \
  --output /absolute/fresh/return-stack-proof.json
~~~

The output file must be new. Both success and the first failure are retained
in its report. This interface performs saved-data verification and decoder
observations; it does not invoke a kernel builder, HIA compiler, linker,
guest or privileged native entry.

The source delivery does not activate this command or revise any existing
runtime build, stack policy, reservation or prior result. The current wait4
campaign and the later 32-provider composition retain their separate
machine-evidence requirements.
