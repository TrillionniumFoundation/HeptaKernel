# LCM original double compilation

The unique frozen compile request `83efb39b47a44518cd433d4390309639ebfe6379` completed in original tool chunk `6508c9` with exit 0. Both original compiler calls exited 0 with empty stderr and identical 5,248-byte ELF output. No compiler replay occurred. Native and GCC calls remain 0 at this snapshot.

The object is `e5c62bf20820596f019067dbf1d59099d666643a`. The separate saved-data checker validated the entire canonical ELF layout, both typed exports `lcm` and `lcm_not_zero` with `[u64,u64] -> u64`, effects 8, no imports, all 3,811 text bytes, and every one of the 672 metadata bytes against the prior frozen prediction. The two public wrappers are each 59 bytes. This is compilation and saved-byte evidence, not an executed LCM behavior result.

`original-compile-execution.json` preserves the original full tool result and exact request, and `report.json` is the unmodified original observer report. The complete original 92-member archive contains the 42 task files at compile-seal time, 49 original qualification files and host Python; its full inventory and mode checks are in `custody.json`. The later canonical data checker and its outputs are separately included here. All 13 archive parts were created and fully reread through Git, and their entire concatenation matches the recorded base64 identity.

The raw object Git creation returned its exact binary SHA. This connector's `fetch_blob` and generic Git blob reader reject non-UTF-8 payloads, so raw binary API readback was unavailable. `lcm.o.b64` was fully reread as text and decoded/hash-checked against every original binary byte. The same complete transport preserves the text and metadata; no binary readback success is claimed. Archive/raw aggregate identities name reconstructed bytes and are not additional Git leaves.

The original compile wrapper has its preserved direct-child 120-second timeout, kill/wait and resource limits; it does not claim the native observer's owned-descendant subreaper behavior. All original outputs remain preserved. Full Linux kernel acceptance stays HOLD.
