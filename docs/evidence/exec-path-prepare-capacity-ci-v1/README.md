# Complete static capacity gate

The original CI accepted either `STATIC_STACK_PASS` or `MARGIN_INSUFFICIENT`
for both stack candidates. That made a 256 KiB capacity refusal compatible
with a successful workflow step. The revised gate requires the retained
64 KiB insufficient-capacity control and a successful 256 KiB candidate.

The change also checks complete native instruction coverage, all 23 public
exports, byte-bound padding, exact margin arithmetic, zero unknown stack
effects, unchanged original build input and zero subject/guest execution.
The selected candidate remains a static result, not a live runtime adoption.

`workflow-before.yml` is the exact original workflow at main commit
`bdae7886b05387a4bc0e43801deb65059de619f8`; `workflow-after.yml` is the candidate.
The verification reconstructs the complete original workflow by reversing
only the capacity-step label and Python report gate. All other fields and
commands remain byte-identical.

`verify_gate.py` ran the extracted new gate on both complete, actual read-only
stack reports from the corrected checker. They each derive 100,048 bytes
including the unchanged 3x plus 4,096-byte margin. Both expected results were
accepted. Explicit metadata controls show the old gate accepts an insufficient
production candidate and the new gate rejects it. Five further controls reject
incomplete native coverage, unbound padding, unknown stack mutation, a decoded
instruction count mismatch and a missing export. The controls modify copies;
the complete original report bytes were retained and checked again.

The archive includes both exact workflow sources, this verifier, its result,
all extracted Bash bodies, all Bash syntax-check streams, both original stack
reports, and every metadata gate input, argv, exit status, stdout and stderr.
These are CI gate checks on data. They invoke no HIA compiler, decoder, native
subject or guest, and do not recompute or upgrade the original stack proofs.

The original 18-object CI run remains failed. Its complete build and failed
reader evidence are preserved separately in
`validation/exec-path-prepare-static-v1-20261231/`. A fresh coherent CI run is
required to validate the current compiler diagnostics, corrected stack reader
and this stricter capacity gate together.
