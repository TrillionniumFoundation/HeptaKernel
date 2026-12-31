# CAS32 fixed-probe disassembly repair: saved-data evidence

This change repairs the independent disassembly reader used by the isolated
CAS32 provider. It does not change the compiler, its source, the probe source,
the C observer, the native reader, or either machine-code negative control.

## Original failure and the specific register reuse

The retained r1 qualification report is FAIL in independent-encoding-oracles.
Its process records contain 42 started and 42 completed HIA compiler processes,
zero C compiler processes, and zero observer processes. This directory does not
change that report or award r1 native qualification.

The two retained probe objects are byte-identical (848 bytes, SHA256
479e664dae6aa68b2705b36ec432c8a7adf59ab2566e5785845e5a29a946f1ef).
Their .text is 197 bytes, SHA256
6734e24ad22483f208c55525d48bc2f8d0ef4346017c0a5d24042ba8a7184f3c.

The original checker rejects every [rdx] memory instruction except cmpxchg.
In this fixed probe, RDX is reused for a different pointer:

| Offset | Operation | Meaning |
| --- | --- | --- |
| 0x0f | save RSI at [rbp-8] | Save the internal result-buffer pointer |
| 0x40 | load RDX from [rbp-32] | Load the counter address |
| 0x5c | lock cmpxchg DWORD PTR [rdx],ecx | The one counter-memory operation |
| 0x60 | mov eax,eax | Explicit 32-to-64-bit zero extension |
| 0x70 | load RDX from [rbp-8] | Restore the result-buffer pointer |
| 0x77 | store RAX at [rdx+0] | Return the observed value to the wrapper |

The wrapper sets RSI to its own stack result area before its call. The complete
fixed instruction bytes bind that wrapper, the saved pointer, and every
intervening instruction. Merely accepting all accesses after the CAS, or after
any RDX assignment, would also admit a second counter access.

## Scope of the correction

Only the disassembly_check function and its PROBE_TEXT constant change.
The function now binds every parsed instruction to the complete contiguous
machine-byte sequence, requires this exact one-operation probe, and checks
the three pointer producers. The only additional [rdx] access accepted is the
exact result write at 0x77. An altered saved pointer, alias, instruction,
branch, or wrapper is rejected by the full fixed-byte requirement.

This is deliberately a qualification check for one pinned probe, not a general
register-liveness analyzer. A future code-generator change must explicitly
review and update this fixed probe; unrelated layout changes are not accepted.
The existing DWORD CAS, normalization, encoding, compiler fixed-point,
linked-text, observer, and pure native-reader checks remain in place.

## Actual pure-data checks

The original r1 checker function was extracted with Python AST and reproduced
the original rejection on the retained objdump and .text. The standalone
corrected function accepted two data fixtures and rejected ten. The function
integrated into the complete qualifier was then extracted and checked against
the same saved fixtures. Its AST is identical to the tested function; all
qualifier bytes outside that function and its new constant are preserved.

Accepted fixtures: the real r1 objdump, and the same instructions under a
different path prefix.

Rejected fixtures: an extra counter read, an extra counter write, reloading the
counter pointer as if it were the result pointer, overwriting the saved result
pointer, saving the wrong register as the result pointer, a pre-guard access
through a counter alias, disassembly/machine byte disagreement, an omitted
instruction, a duplicate instruction, and a false result-reload operand.

The instruction mutations are non-executed byte/text data. No generated code
image was loaded or called. All six retained r1 inputs were read again and
remained byte-identical after each validation.

## Files and reproduction

- qualifier.patch is the exact delta from retained qualifier e1e8695c to the
  proposed tools/qualify_hia_kernel_cas32_v1.py.
- fixed_probe_check.py and run_data_controls.py are the original standalone
  pure reader and executed data-control driver.
- data-controls-v1/ contains every complete fixture and its original report.
- verify_integrated.py and integration-data-readback-v1/report.json bind the
  integrated function, source delta, fixtures, and unchanged original inputs.
- integration.stdout, integration.stderr, and integration-command.json retain
  the final pure-data invocation's streams and observed terminal result.
- publication-manifest.json identifies every payload by size, SHA256, and Git
  blob SHA1. It does not contain itself.

The two data drivers use the recorded absolute r1 provider and repair paths.
To replay the integrated pure check, restore those exact data paths and use a
fresh integration-data-readback-v1 directory, then run:
python3 -I -S -B /tmp/heptakernel-a10c-cas32-disassembly-repair-v1/verify_integrated.py

Do not delete or replace the recorded output to replay it; use a separate
restored tree. The first driver was executed without Python optimization.
The integrated driver explicitly refuses -O and -OO before creating output.

This repair task ran zero HIA compilers, zero C compilers, zero native subject
calls, and zero guests. C1-C3 completion is evidence from the unchanged original
r1; full provider/native qualification still requires a new authorized run.
