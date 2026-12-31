# Runtime107 CI driver boundary validation

This directory preserves the original report and raw streams from the actual 12-test execution using the original CI Python 3.13 binary. The report records the exact source and interpreter identities, command, working directory, exit status and monotonic interval. The raw streams are copied byte for byte; their recorded original local paths remain unchanged.

The tests execute real host processes and files, including binary failure output, timeout termination of descendants, and a normally exited parent that leaves a live child. A failed or leaking stage stops the pipeline. Saved clock checks preserve both original report histories and reuse one fixed receipt.

These bounded transport, process and receipt checks perform zero HIA compiler invocations, native subject calls and guest boots. They do not qualify the runtime107 image or close the full Linux rewrite. Full Linux acceptance remains HOLD.
