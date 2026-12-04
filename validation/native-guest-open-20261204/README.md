# Fresh native open-existing / OFD recovery receipts

These receipts come from an isolated `git archive` of local source commit
`6f4cf4d6d275412137e2c14499fc4c19af046d9d`, with no source overlays. Its complete
Git tree is `e729ca09eb8ff165911813162396a3eed1922e5f`, identical to published
source commit `c2327f2b1c27613756cab31acdf4a9d6af15c0cc`.

Both Make targets were rerun after recovery. The result is 586 native checks,
eight native mutation controls, 28 PC/Q35 runs, 77 actual CPL3 syscall sites,
29 complete unchanged native objects per image, and 69 matching raw Linux
calls with eight explicit policy exclusions. Existing fcntl, fd-exec,
sequential and positional selected adapters remain byte-identical after
preprocessing.

The full native build/run manifests retain object, source, image, observer,
trace and log hashes. Positive serial logs are included here; complete ELF,
mutant source, object, trace and log artifacts are uploaded by the dedicated
CI workflow. No receipt from the lost temporary environment is used. Full
Linux acceptance remains HOLD; see `docs/vfs-guest-open.md` for boundaries.
