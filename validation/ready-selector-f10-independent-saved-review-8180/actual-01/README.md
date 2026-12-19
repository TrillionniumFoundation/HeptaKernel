# f10 independent saved-data reader — first failed observation

The fixed reader `142acfd6e2a1c250bf257001e36a058580bb7137` was invoked once under recipe `a2750c0e6cad4d642117a58708a139a8224d76f6` and ROOT gate `01fd5866f0e85aa97d7b529bae64a5b177830489`. Its original synchronous terminal was `a9445c`, exit 1. That version has stopped permanently.

The reader refused in `source_join` while checking that the pinned whole HIA source contains 32 uniquely named functions. A new read-only declaration inspection confirmed exactly 32 headers. The reader's entry-label pattern omitted digits, so it missed the existing `f33` declaration with `entry(b0)` and counted 31. This is a reader parsing defect; the saved author proof and source were not changed. The later expression, trace, CFG and entry-route checks were not completed by this invocation.

## Complete retained evidence

The original stdout is empty. The complete stderr and `failure.json` are exactly the same 33,757 bytes, SHA-256 `6f89f4541f8653d8c76814cbab80b979c576c8c924e99bb5187f479fb89d4d80`. The output directory contains only `failure.json`; no success report exists.

The failure includes all 26 complete before/after identities and exact stat strings for the 25 fixed data files and this new method. An additional new standard-library retention read verified all 26 files again, 5,868,579 bytes in total, and required exact equality with those original receipts. Its terminal was `50a19c`, exit 0. It did not call the reader.

`original-execution.json` retains the exact launch, original initial/terminal, complete streams, immediate six-file prelaunch check, first saved-output capture and complete retention reader source/invocations/outputs. The separately retained declaration diagnostic includes its own source and original `b0db80` terminal. No prior project checker, decoder, interface method, compiler, object, target, emulator, guest, loader or owner was executed.

## Status

This packet records a failed first observation, not a successful independent review. The previously frozen source-stage and source reviews remain historical records and do not replace this actual failure. A corrected source must have a new immutable identity, separate recipe and fresh output paths, a new source review, and its own explicit first-observation authorization. Neither this version nor any old producer is rerun here.

All original f10 premises and unresolved normal-callee, parent/outer physical isolation and hardware conditions remain unchanged. No kernel or full-Linux gate is closed by this packet.
