# Original wait4 tool-resolution preflight failure

This package preserves the completed original run 50427981769, attempt 1, job 155594152926, at head 6d675843327f13389f8a660ff0061b5f37e2b79c. It contains the complete returned server run and original-attempt jobs JSON, artifact list, full 64,548-byte job log, all eleven original artifact members and a complete base64 transport of the original ZIP. No workflow or original project operation was repeated.

## Actual original result

The server records completed/failure for the run and its single finite-tool-resolution job. Runner 1000123986 completed nine steps. The validation step failed; the source recheck, saved-output export and artifact preservation steps succeeded.

The original 25,740-byte report is Git blob b51aec5544437c9aefc789161b988696f59a305a, SHA-256 b2d76dd1cb9a1af099b9bffba3e173f8cf104c5b9dfa60adeccc72b8dca32dd2. It records FileNotFoundError for /usr/lib/gcc/x86_64-linux-gnu/13/cc1 while admission resolves that path. The complete original traceback is retained as scene/runner-failure.txt. This observation establishes that the exact path was absent in that job; it does not establish where a usable GCC cc1 resides.

The original report records GCC, compiler and native subject attempts all zero and subject launches all zero. The command list is empty. Tool-discovery subprocesses are zero. The final ownership closure is closed with status NO_SUBJECT_ATTEMPTED and empty signals/reaped lists. Object, native, canonical, linked, postcheck, restoration and restoration_progress fields are null. No candidate binary, real 32-provider graph qualification, default-bridge replacement or kernel qualification resulted.

## Complete original-byte recovery

The original job log contains a contiguous seven-record transport at lines 275 through 281: report BEGIN, three 12,288-byte-bounded PART records, matching END, then explicit missing subject.o and native records. The new pure JavaScript extractor verifies the fixed whole log, order, canonical base64, each part SHA-256, whole report size/SHA-256/Git identity and strict UTF-8 roundtrip. It preserves the original report body without JSON serialization.

The dedicated GitHub artifact tool was called once for the observed original artifact 17289158097. Its ZIP is exactly 53,739 bytes with SHA-256 b965b6153bb6937639f41127f15d9aaa3515fb10547ab7f5552765133f970b3f and binary Git identity 380770ef806e025f5df4b49da95f977510cb67cb. All three values were recomputed over the full download; the SHA and size equal the original server artifact response. The local original ZIP copy is 0600 and was read back in full. The base64 file is a transport of those bytes plus a final newline, not the binary ZIP itself.

All eleven ZIP members were read as data, checking regular unencrypted unique safe paths, size caps, complete content identities and CRC. Their total is 191,551 bytes. The report matches the log-recovered bytes exactly. Its ten-member output_inventory_before_report exactly matches the other ten original ZIP members, including original 0600 permissions. The complete prior-zero-subject-failure.json equals the report's embedded proof as JSON. The original scene holds the previous failure's eight full provenance input copies, the new prior-admission proof, the new report and its complete traceback.

The original request a864ac3854417de6eba39e662c3a0c5313b0bede and runner 154bba8c194bbfe80d070eb6ab88cbb58ae552df are retained as exact identities from the original report; the complete original workflow is also saved. The earlier failure remains distinct: run 50417046306, job 155557621401, head d6040c3b120ec63726b37013d61cde9e4aae1964. Neither failure has been relabeled as a success.

## Collection scope

Only API GETs, the dedicated artifact download and new bounded source/data scripts were used. No original saved Python source was imported or executed. No model, HIA compiler, GCC, native, gate, guest or workflow-dispatch call was made. ZIP members were not extracted into an executable scene. Original text bodies are copied exactly; Git repository mode 100644 is distinct from the original ZIP's regular 0600 member modes, which remain recorded.

The acquisition-method template differs from the executed data script only by replacing its private temporary URL assignment with an environment lookup. The temporary signed URL is omitted; the stable file reference, complete artifact bytes, actual terminal and verification output are preserved. The separate member-read method and its complete terminal are also retained. These are new data-only observation methods, not original project methods.

The frozen successful-run preparer df586ff4fd1a1dfdb0176389ba69244abfef897a requires success from this exact original run. This failed original cannot satisfy that condition. The preparer, source candidate and its success predicates are unchanged, and no preparation or candidate admission was performed. Any future work requires a separate reviewed campaign and its own observed original success; this packet authorizes no rerun.
