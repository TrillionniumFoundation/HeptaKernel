# Original CAS32 qualification attempt r1

This directory retains the complete first local execution of qualifier `e1e8695cfa900ef37bf655a999f6bba773018602`, published in commit `3a37b90abfb2205b70cb08502dc34517aadf63b5`.

The original result is **FAIL**, at `independent-encoding-oracles`, with `additional target-register memory operation`. The run actually completed all 42 HIA compiler commands, including the compiler/raw fixed-point gates and refusal checks. It performed zero C links, zero observer processes and zero native subject calls. It is not an admitted CAS32 provider.

The retained disassembly contains the DWORD CAS at offset `0x5c` and explicit zero extension at `0x60`. RDX is later reloaded from the saved return-buffer pointer at `0x70`; the return-buffer store at `0x77` was classified as an additional access through the target register. The correction must distinguish these pointer lifetimes while continuing to reject additional accesses to the atomic variable.

`qualification.json`, `execution.json` and `probe-disassembly.txt` are unchanged original files. `attempt-summary.json` describes the observed result. The compressed archive contains all 407 regular files and 73 directories of the original attempt: the six pinned source files, 43 original upstream import files, original author capsule, preparation and runner sources, command inputs/outputs, seed copies, generated compiler artifacts and original failure report. Every file byte and mode was checked after packing. Nothing in the failed provider was rewritten as a success.

To reconstruct the archive, concatenate the 20 files listed in `archive-parts.json` in array order. The resulting file is 942,628 bytes with SHA-256 `cadee91ff7c481061eeeb98999dad71a68ca87d0cbce043bbd40fa9407fc235d`. Each part has its own byte count, SHA-256 and Git blob identity. `archive-index.json` records every original member and permission mode. Reassembly and inspection do not invoke any compiler or subject.
