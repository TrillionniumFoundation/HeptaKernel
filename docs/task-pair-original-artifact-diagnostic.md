# Read the third task-pair failure's original register bytes

This revision reads only the fixed **third** normal run. The previous
read-only diagnostic remains immutable at
`12a8616bf76d5b78eb544b33ae4aceed7da47a2a`; its second-run evidence is not
rewritten or attributed to this case.

## Fixed original case

| Field | Required value |
| --- | --- |
| Repository | TrillionniumFoundation/HeptaKernel |
| Source | 451bfbcfad003fed2902f9d2de2052a6cadadf6e |
| Run / job | 49418708122 / 152113100024 |
| Artifact | 16822306552 |
| ZIP bytes | 74,090,506 |
| ZIP SHA256 | c811dffe3fde831e2e60bc0bdeab106bde0a34238ccba8dcbca757f385a5a323 |
| Regular members | 4,250 |
| Image-report SHA256 | 98dd8740c45b5005c3b5e10f42f849371535c68d05e783b5baa680693017cfa2 |

The original job passed steps 10 through 16 and failed step 17 at the saved
register comparison. Its traceback reaches validation after capture.
Exact attempts and guest counts must come from the original artifact.

## Readback

The reader preserves the original ZIP and checks its complete size and
SHA256 before parsing members. API metadata, full member inventory,
selected raw bytes and hashes, original QMP responses, attempts and failure
report are retained. Names must be safe relative paths; only directories,
regular files and unspecified regular mode are admitted. No archived
program is loaded or executed.

For each captured attempt it selects the one register response after the
saved host stop, then compares that response's exact UTF-8 encoding with
the complete saved cpu.txt bytes. It separately passes those same inert
bytes through default universal-newline TextIOWrapper, reports whether
that text differs and records the CRLF count. It never normalizes either
input to make the required byte equality pass. A future observer fix must
retain strict byte comparison.

All four original memory files are checked against the original attempt's
full size and SHA256. The saved GDTR address/limit locate a 72-byte GDT
view inside the original kernel memory file. Exact bytes, hash and TSS
access byte/type are preserved. This reads previously captured data, not
an emulator. It does not execute the full trace oracle or grant complete
owner-entry/runtime credit.

Output is under build/task-pair-original-artifact-diagnostic/, with source
checks under build/task-pair-artifact-source-state/. Schema is
heptakernel.task-pair-register-persistence-artifact-diagnostic.v1.
PASS means only this fixed readback succeeded; original partial owner
counts remain unknown unless the original report supplies them.

## Permissions and execution

The dedicated codex/task-pair-artifact-diagnostic-* pattern does not match
the normal runtime workflow. Permissions remain contents:read/actions:read.
The token reaches only four fixed GitHub API paths. The signed artifact
redirect uses a fresh unauthenticated request and HTTPS redirects only.
Tokens and signed URLs are not stored.

Only Python's standard library is invoked. There are no compiler, native
library, emulator, subprocess, fault, protected-memory or modified-code
execution paths. New compiler/subject/guest counts must all be zero.
All original failures remain preserved. Runtime, bounded task-pair and
default wait4 qualification remain false.
