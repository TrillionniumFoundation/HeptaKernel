# Complete saved-data readback

`tools/read_ordinary32_provider_data_ci.js` reconstructs the six complete O32-DATA files from an original whole GitHub job log. The caller supplies the independently retrieved original run/head/attempt context, pinned request and wrapper identities, and the two original gate byte-count/SHA256 pairs from the frozen recovery dependency.

The reader requires one ordered session, complete noninterleaved file framing, contiguous 12,288-byte parts, canonical JSON and base64, exact byte counts, whole SHA256 and Git blob identities, all six file terminals, and a matching session terminal. Empty stderr is represented by zero parts. Missing files, failure markers, partial or duplicate frames, mismatched identities and any protocol frame after the terminal are rejected. The total recovered raw bytes are bounded at 4 MiB.

This produces `COMPLETE_SAVED_BYTES_ONLY`. Server job/run success, the actual restorer return, the complete recovery receipt and the unchanged whole-input/readback inventory still require their separate original-evidence checks. The reader never parses, loads or executes gate binaries and does not grant archive restoration or native qualification.

The saved control method was executed once against synthetic data, including a multipart binary and empty stderr. Its 23 checks cover complete-byte reconstruction and rejection of truncation, ordering/offset errors, altered bytes, duplicate JSON keys, wrong run/source/gate identity and failure markers. These are transport controls, not original recovery or kernel execution. The original archive and gate bytes were not read by those controls.
