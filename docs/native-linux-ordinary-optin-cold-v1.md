# Isolated ordinary-only remote cold runner

From exact GitHub commit `eecd942a8d6788465b00af479fce656693ca0a1d`, a clean directory was materialized using only 29 allowlisted files returned by the GitHub connector. Each remote Git blob identity, length and SHA-256 were verified before and after testing. Total 346,142 bytes. The manifest does not follow a moving branch. The test runner invokes the existing ordinary candidate runner entry points with qualified compiler and separately supplied exact upstream Linux checkout; it does not change the shared ordinary ELF validator, production tools, default route or kernel configuration.

Run only with the explicit opt-in flag:
```
python3 -B tools/replay_ordinary_lib_cold_v1.py --opt-in-ordinary-only \
  --materialized /absolute/canonical/clean-directory \
  --linux /path/to/pinned-linux-checkout \
  --compiler /path/to/qualified-hia-compiler \
  --receipt /path/outside/clean-directory/result.json
```

Actual remote-only count_argc and finite EUC-JP runner replay matched the historical stable fields, typed object/link hashes, original C translation-unit identities, 16,587 valid rows / 49,761 original C comparisons and outcome digests. Both C binary hash lists differ from historical, explicitly retained: no claim of byte-identical C executables. The original C TU and all actual observations are exact. Changed bytes, missing file, unexpected file, symlink, missing opt-in, and initially noncanonical root were rejected. No candidate input changed. The temporary original-runner allocations were 344,064 and 1,441,792 bytes respectively. No real registry, actual filesystem path handling, command execution, production or full Linux acceptance.
