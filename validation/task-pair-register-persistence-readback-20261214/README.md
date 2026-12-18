# Actual original register persistence readback

The fixed read-only diagnostic `e170df08845247ab6abcbc5fbaeb44856cb5b9da`
passed in [run 49422344604](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49422344604),
job 152125758492. It read the original third failed run's ZIP, verified all
74,090,506 bytes against SHA256
`c811dffe3fde831e2e60bc0bdeab106bde0a34238ccba8dcbca757f385a5a323`,
checked all 4,250 member headers and selected twelve original files.

## Confirmed byte-level failure cause

Original PC case p0-s0-e60 completed capture and QEMU exited zero. The
original report records exactly one started guest, zero completed
observations and an unknown actual owner-entry count. Those counts remain
unchanged; the full independent trace oracle has not run for this readback.

The final QMP response, request ID 5, and original cpu.txt are **exactly the
same 2,052 UTF-8 bytes**, SHA256
`e86499380dd3ce08511f18486f6a8ae62f335dc8591f201542c044d1196a699b`.
They contain 34 CRLF sequences. Python's default universal-newline reader
returns 2,018 characters, so the original comparison of an untouched QMP
string with Path.read_text() fails. This readback required exact raw byte
equality first; no normalization was used to make that comparison pass.

## Previously captured memory

All four original dump size/hash identities passed: kernel 1,257,472
bytes, parent and child 12,288 bytes each, and user code 385 bytes.
The original GDTR points to 72 bytes at 0x145860. The saved kernel file
contains those exact bytes, preserved here as original-live-gdt.bin:
SHA256 `27c10533f2755ccc6258e39c91f523f7f4cad40992bb18459b8ebf9d9f3045ba`.
Its TSS access byte is 0x8b, type 11. This is original memory readback
from the third run; the earlier second run still has no GDT dump credit.
It does not substitute for full descriptor, authority and trace replay
or the remaining fifteen normal guest observations.

## Preserved evidence and scope

job.log is the complete 48,660-byte decoded diagnostic API log.
original-cpu.txt and original-serial.log preserve exact decoded original
strings, including CRLF. JSON files named from-original-log preserve the
complete parsed original values, with explicit reformatting. The GDT
binary is reconstructed solely from the diagnostic's exact hexadecimal
bytes and is tied to its printed SHA256.

[Artifact 16823143946](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49422344604/artifacts/16823143946)
retains the complete original ZIP, all selected raw memory and log members,
full inventory and diagnostic sources. It is 71,771,320 bytes, SHA256
`7c6b10ad2c0f34887aabfb2ba223994bc7832cb7f7afc8b55c644b19e650c8d0`.
The ZIP and full memory files are not duplicated in this Git checkpoint.

This diagnostic starts zero compilers, native subjects or guests. It
executes no modified code, deliberate fault or protected-memory probe.
All original failures remain preserved. Complete bounded-runtime and
default wait4 qualification remain pending.
