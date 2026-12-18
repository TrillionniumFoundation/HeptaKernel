# Exact interpreter and private /tmp preparation for the frozen 106 candidate

This checkpoint preserves a deterministic prerequisite defect and its prepared execution fix. It does not qualify a kernel, replace any frozen source, or claim that a full collector ran.

## Defect and exact change

The original Make recipes invoke `python3`, while the old history and collector requests invoked `/usr/bin/python3.12`. The original selected-reference verifier records the literal `sys.executable` spelling and compares the complete saved record. The historical canonical27 failure and canonical28 success retained here demonstrate why a matching resolved executable hash alone is insufficient. New history and collector requests therefore invoke literal `/usr/bin/python3`; the original matrix driver and all original102 Make commands remain byte-for-byte unchanged.

The parent independently reproduced the GNU Make output-sync failure with read-only `/tmp`, then passed the identical Make command using a task-owned writable `/tmp`. The prepared requests add only `--bind TASK/tmp /tmp` immediately after the initial `--ro-bind / /`, along with the interpreter correction and new operation keys. The root-approved matrix request `576a1e365358a21f372f0f4c09bbcfadb3cece60` is preserved without re-encoding.

The four published collector/reader sources remain unchanged. Only the external staging/collection driver gains exact interpreter, config, and prepared-request binding checks. A successful stage would produce a complete toolroot manifest tied to all 3037 frozen files and the original orchestrators. The original stage02 directory, request, manifest, and reports remain intact.

## Actual launch outcome

The stage-only request `e09a54419957b4aefb7ff4069969ef6b41de18b6` was submitted once under its stable key. The tool returned job `1a286f2eac5-774e-3f66` with `launch_unknown`. Read-only reconciliation then encountered SSH255 and an absent remote job directory; the stage03 directory probe also reported absent. One subsequently authorized call with exactly the same request and key returned `reused=true`, `retried_launch=false`, and an unavailable, nonauthoritative status. No key or payload was changed to launch a replacement.

Accordingly the new import/CLI/interpreter gate is **UNKNOWN**, not PASS or an observed process failure. The proposed stage03 remote paths are unconfirmed. No new toolroot manifest is asserted to exist. Full matrix/history/collector execution remains blocked on their real prerequisites. The raw MCP response text is retained without parsing and re-serializing its 64-bit fingerprint.

## Proposed paths after a future confirmed preparation

- Task root: `/data/heptakernel-284970-build/fionbio106-collectors-38c3e2fe-stage03`
- History request: `history-request.json`
- Collector request: `collect-request.json`
- Collector driver: `collect.py`
- Full input manifest: `toolroot-inputs.json`
- Preparation result: `preparation/report.json`

These paths are preparation destinations, not claims of successfully staged artifacts. The only active frozen runtime remains `3d282b5fc6bad2127f00188ec6ce27c4be43793a`. No native, Linux, HIA guest, original102 matrix, history, or complete collector job was started by this checkpoint. Full Linux acceptance stays HOLD.
