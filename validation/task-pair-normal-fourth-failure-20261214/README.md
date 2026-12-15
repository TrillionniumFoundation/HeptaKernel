# Fourth normal run: full IRQ trace difference

Source `88252d53af14f0663251b775488cfede2f0b786e` failed in
[run 49424257729](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49424257729),
job 152132355119. This directory preserves the complete 190,027-byte API
log, run/job/artifact metadata and the actual preflight output.

Steps 1 through 16 passed, including all original 37 TR text cases, the
eight file-custody cases and their replay, five released compilers, the
original three-object graph, eight whole-image/four-stack proofs, models
and same-source preflight. The CPU register byte comparison now passes.

Step 17 enters the unchanged strict trace oracle. In case p0-s0-e60 the
first row passes, and row index 1, the IRQ, fails complete equality at
task_pair_normal_oracle.py:279. No field is ignored and no model adjustment
is made in this evidence commit. The original trace must be read and the
difference localized before selecting a fix.

At least one actual guest ran. Exact total guest/owner counts and completed
observations remain unknown here pending original member readback.
Artifact 16827180001 has 4,252 uploaded files, 74,106,373 bytes and SHA256
`390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719`.
It is not duplicated in this Git checkpoint.

The next diagnostic is limited to original files and pure model analysis,
with zero new compiler, native subject or guest execution. The prepared
unhinted IRQ model is distinct from history's actual-RIP-hinted comparison
and cannot be substituted for its expected result. All original trace,
memory, flags, stack and matrix gates remain intact; qualification is
still pending.
