# Linux clocksource_delta: complete source and independent model evidence

The HIA leaf implements the complete supplied-value clocksource_delta definition from pinned Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its four u64 arguments are now, last, mask and max_delta. It subtracts with 64-bit unsigned wrap, applies the arbitrary mask, then returns zero only when the masked delta is strictly greater than max_delta. Equality is accepted.

The actual nine-control job 1a2a2dd9464-d253-12eef completed with exit 0, all 9 tests passing, no failures/errors/skips, and complete 407-byte stdout / empty stderr. Inner unittest output is 1527 bytes. All 21 declared source/data inputs were read and remained byte/mode identical.

Evidence contains 19,900 unique full-word vectors with independent integer-model and source-interpreter agreement, 14 literal boundary cases, 9 detected semantic mutants, 12 structural refusals, and 65,536 low-four-bit quadruples executed with 64-bit source arithmetic. The bounded exhaustive subset covers four arguments in 0..15; it is not a full-u64 exhaustive claim. Both return paths were exercised: 15,286 accepted and 4,614 rejected.

The HIA source has one function, three blocks, seven instructions, one u64 result and four scalar register words, with no imports or memory effects. The text interpreter makes 86,025 calls in this source-validation job. HIA compiler, instruction decoder, gate, subject library load, native call and guest counts are all zero for this stage. Compiled-object qualification and actual machine-code execution are separate follow-up work.

The archive preserves every original source/model input, full vector JSONL with original u64 words, source snapshots, preparation outputs, raw durable-job records, source retrieval, independent read-only peer review and complete source/driver inverses. The packer uses only standard-library I/O and compares each archive member's full bytes and modes with its input before rereading originals. Original tool responses are retained as text, including full-width fields.

The independent peer review e1629d16b0a4a3735c01fad9b73e4d91e9c35148 inspected complete Linux/source/model/control text and found no concrete defect. It did not rerun tests or execute native code.

These results qualify a supplied-value helper. They do not mark hardware clock acquisition, timekeeping synchronization, syscall conformance or the full Linux rewrite as complete.

The first packaging attempt (1a2a2e5a44f-d253-12f96) failed while looking for the older packer's fixed-inputs.json path. The clocksource preparation uses preparation-r1/audit-inputs.json instead. This corrected archive keeps that actual manifest, the failed pack output directory and its original request/status/557-byte stderr. No source tests, interpreter campaign or native work were rerun for the packaging correction.
