# Syscall32 CI source and boundary validation

This archive contains source and synthetic boundary qualification of four new
CI files. It is not a completed GitHub CI run. No new native subject call or
guest boot occurred. Historical cloud canonical paths were lost; no additional
historical full-report replay is claimed.

The final revision passed 25 CI gate tests. The earlier complete lightweight
campaign passed nine commands: CI unit tests, syscall32 generator check, host
source/model check, guest generator check, seven guest preservation tests,
sixteen source-only preparations, TR/custody/RF tests and their saved replay,
and seven QMP transport tests. Future CI must still execute actual host710 and
guest32 campaigns and all original verifiers before granting its own PASS.

Archive members:
- source/: exact four delivered files and unchanged original normal workflow.
- checks-r2/: all nine raw command stdout/stderr files, source-only preparation,
  TR/custody/RF inputs and outputs, and QMP outputs.
- checks-r3/: final 25-test stdout/stderr and exact source identity report.
- provenance/source-copy-receipt.json: all 3850 copied original file identities
  at the named Git commit; the final report confirms none changed.
- provenance/setup-attempts.json: exact raw stdout/stderr and terminal states
  for cancelled clone and three setup/dependency failures.
- provenance/helper-before-final-boundary-fixes.py: initial reconstructed helper,
  retained separately from the final tested source.
- manifest.json: length/SHA-256 for every other regular archive member.

The source was reconstructed as a new version after temporary cloud storage
was lost. This is not claimed as byte-identical restoration of that draft.
Default wait4, general runtime, fork, resource reclamation and general scheduler
remain unqualified; full Linux acceptance remains HOLD.
