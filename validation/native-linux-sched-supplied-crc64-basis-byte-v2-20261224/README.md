# CRC64 independent byte basis — strict HOLD

Only anonymous supplied non-security numerical byte values. The prior
same-ABI fixed-output candidate strict15352 PASS remains unchanged.
Each original 8-bit table value is linear over GF(2), so the new
mutually exclusive alternative computes the xor of the eight fixed
basis vectors selected by the corresponding byte bits, and the
remaining seed shift. All 512 values from the exact original generated
BE and reflected tables are matched by this decomposition. The input
preflight, cap16384, seed/public complement semantics and exact output
serialization remain unchanged. The original BE byte provider remains
for prior variants; the new candidate has zero imported symbols or
relocations.

The already completed historical test (runner SHA256
e2aae18b933212baa49f15fac08317033670564af30031b1f53ee3eded720bb7)
had 2,951 defined rows including raw/public reflected projections and
six true LP64/i386 O0/O2/UB original C profiles, 35,412 original
sequential numerical assertions, 516 split equivalences, 32 no-write
refusals, four null-empty checks and three compiled mutants. Both
actual 16KiB user-stack guards completed 38 calls each with original
4KiB caller reserve, two stack and two input guard faults. This
historical execution is retained but is **not an acceptance**.

The unchanged decoder gives raw SP4160 and engineering16600 for each
entry in both independent cold standalone images, 216 engineering
bytes over 16384. Therefore HOLD. The requested diagnostic cost run
was stopped immediately on instruction after observing HOLD; its
process exited130 and no complete cost receipt exists. No performance
or adoption claim. No further execution of the over-bound candidate.

The current replay is static-only, using the original identity pins
to reproduce the exact object and both strict failure witnesses.
It does not invoke any actual candidate function and records zero
actual calls. Use this replay, not the historical execution:
```
python3 tests/test_linux_sched_supplied_crc64_basis_byte_v2.py \
  --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
  --source-bundle <pinned-bundle> --build <empty-dir>
```

The candidate is not selected and is not a replacement for the earlier
strict-pass version. No actual files, protocols, network, devices,
authentication or kernel/system state are involved.
