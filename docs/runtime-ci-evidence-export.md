# Qualified runtime archive readback

`tools/export_runtime_ci_evidence.py` reads the fixed successful runtime-90 archive from run 49768412257, source `255dbe3992576596bbbf57732f1fc01cb13714db`. The associated workflow uses `contents: read` and `actions: read` to retrieve the existing run, job, artifact and exact source workflow. No artifact entry is executed, imported, linked or loaded.

The original artifact is 1,092,055,190 bytes, SHA256 `d77680877407856bbf4115d3fda20751deb4f50b7529771b537c179444eafe36`. The extractor checks that complete identity, hashes every regular archive member, preserves raw JSON reports/environment files, checks all 90 native object identities and the final receipt's path/byte/hash records, and matches the declared and invoked ordered 82-target lists against the pinned source workflow. It publishes a smaller evidence archive for independent inspection.

The export is a readback of an existing runtime run, not a new runtime replay. Its eventual PASS must come from the actual job; source publication alone does not claim it passed. Process authority, ordinary architectural callback return and full Linux compatibility remain separate obligations. The original receipt retains full Linux acceptance `HOLD` and `full_hia_rewrite_complete=false`.
