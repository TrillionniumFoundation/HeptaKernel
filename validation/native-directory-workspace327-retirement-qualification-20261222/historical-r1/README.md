# Directory workspace327 retirement R1: preserved failed campaign

This capsule preserves all three original R1 evidence directories without changing bytes, modes, nanosecond modification times, or failure statuses. The campaign completed **47 HIA compiler processes and 7 native gate calls**, then failed during host observer construction because Python's `fcntl` module had no `F_SEAL_WRITE` attribute. There were **0 subject call attempts, 0 subject returns, and 0 guest executions**. Compilation and stack evidence do not establish runtime qualification.

The archive contains **1900 complete regular files (44,715,475 bytes)** and 101 directories: the original `FAIL` report, full traceback/stdout/stderr/process status, generated objects and compiler outputs, source snapshots, build/stack/admission receipts, and separate pure-model preflight. No log is truncated or overwritten.

`manifest.json` maps each member to its original path, length, SHA-256, mode, ownership, and exact modification time. `archive-readback.json` records a separate reopen of the archive and manifest, complete comparison with every original file, mode/time comparison, and unchanged full-root inventory. Packaging ran no compiler, native subject, gate, or guest.

Qualified compiler distributions, original qualification reports, and GNU/Python host tools remain external prerequisites. Their recorded identities remain in the original reports and summary. Historical source bytes under `inputs` are authoritative; this capsule does not claim that later repository revisions equal those inputs. Default runtime integration and full Linux acceptance remain HOLD.

Archive SHA-256: `fa483eff6289164e3b0b4f0d75af5589494ed762d4c814cb26c34967fcd69cb5`.
