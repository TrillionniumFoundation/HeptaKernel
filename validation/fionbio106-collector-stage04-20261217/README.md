# Completed stage04 collector preparation after formal retirement

The original stage03 launch remains historically UNKNOWN. The formal `h_process_retire_unobserved` API used its exact original request digest under the original remote launch lock and confirmed an immutable future-launch fence. The initial retirement communication uncertainty and final confirmed receipt are both retained. No runtime registry was edited, no original request was replayed after retirement, and historical execution or business effects were not rewritten as absent.

After that confirmed fence, an independent stage04 directory and operation key ran the same staging, import, CLI, and argv checks. Job `1a286f916e1-774e-3fbe` completed with exit 0 in 18.056990171782672 seconds. Authoritative status confirms complete, durable output: stdout 215 bytes, stderr 0 bytes. Intermediate SSH status timeouts are preserved alongside the eventual success.

## Actual checks

- All 3037 frozen 3d source files were checked before and after and remain unchanged. Their full manifest rows also equal the previously preserved stage02 manifest.
- Four published collector/reader modules imported from the new external tool root; 271 dependency modules imported from the original frozen root. The static source inventory contains 283 entries.
- All three actual `--help` commands returned 0 without stderr.
- Literal `/usr/bin/python3`, PATH resolution, resolved `/usr/bin/python3.12`, and original Python SHA256 `6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410` match exactly.
- The original history argv constructor was checked without executing the history module. Original matrix/history drivers and original102 Make rules remain unchanged.
- The root-approved matrix request and prepared history request remain byte-identical. The collector request is bound to the new stage04 directory and its own unused future operation key.
- The complete 1304091-byte input manifest and deterministic 297811-byte gzip are retained. Remote chunk hashes, decompressed SHA256, Git blob identity, and a full Git readback of the uncompressed bytes all agree.

## Ready external preparation paths

Task: `/data/heptakernel-284970-build/fionbio106-collectors-38c3e2fe-stage04`

The actual staged files are `history-request.json`, `collect-request.json`, `collect.py`, `toolroot-inputs.json`, and `preparation/report.json`. The first two prepared requests now use the required literal Python spelling and a task-owned writable `/tmp`. The collector keeps the original frozen runtime mapping read-only. The new manifest binds config, original/prepared request bytes, original orchestrators, full frozen inputs, and published collector sources.

This closes only the external preparation gate. No full matrix, history, collector, native build, Linux execution, or HIA guest was started. Those executions still require their original real prerequisites and remain under the parent task's control. Full Linux acceptance remains HOLD.
