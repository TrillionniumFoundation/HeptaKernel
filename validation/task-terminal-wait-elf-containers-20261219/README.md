# Terminal-wait exact ELF container compatibility

The 51,896-byte current library and 51,960-byte historical library are reproducible linker containers for the same complete admitted HIA object. This audit links four variants and performs static verification only. It adds zero native subject entries, Linux calls, or guest executions. The original 896-call Linux-reference comparison remains pending on the published fix.

## Actual reproduction

Input object SHA-256: `3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19`. The input is the actual object from the original local `1692b99bf6b400cccc3d1ba03cb3d7d5242b5239` native campaign. Linker: GNU ld (GNU Binutils for Debian) 2.44. Every run uses the original `-shared --no-undefined -Bsymbolic -z noexecstack` arguments; only the stated hash-style argument is added. Full commands and section identities are in `link-reproduction.json`.

| Hash style | Bytes | Complete SHA-256 | Admission |
|---|---:|---|---|
| Default / explicit GNU | 51896 | `dc85c2a7cb9a4af5fff02e29e95de44dfc8bb8aa1e48b052a75caa2dc034eef6` | Exact current pair |
| Both | 51960 | `15fdc1f097dc56b99b51b2aa6ffad07d003e58f1c8c59f36c120b671178f2322` | Exact historical pair |
| SysV only | 51888 | `dd97e78c9edd1f10def8111bad1439e7803af5a32d2f6b73ce80bf203bb1014a` | Rejected |

The historical identity comes from `e6627d5dd3b84d383c7e27587157c85d6e0fe327`, `validation/task-wait-observe-20261217/native01/native-report.json`, Git blob `92435f4e0b9421c14bd4939d246c3590dd37d32e`. That original report already contains five exports. The exact historical binary is reproduced with the current linker using `--hash-style=both`; this does not infer the historical linker's version.

The historical container has an additional 44-byte `.hash` section, a `DT_HASH` dynamic entry, and 12 section headers instead of 11. Dynamic and symbol section indices and offsets change accordingly. Alignment absorbs the additional section payload; the final file grows by one 64-byte section header. Both files have section headers at offset 51192. The entire `.text` remains 37143 bytes, SHA-256 `030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28`, and the entire `.hia.abi` remains 1632 bytes.

## Retained proof and exact acceptance

The original native verifier passed again on the actual local report. Its original `text_binding` and `measure_stack` functions then passed for both reproduced containers. The complete text, ABI records, all five export addresses and sizes, and every export's complete native stack graph equal both original native reports. Required stack bytes for publish / plan / validate / consume / observe are 27232 / 29152 / 31264 / 35632 / 27472. The 65536-byte capacity and original `3 * (C + 8) + 4096` formula remain unchanged. These full static receipts are in `equivalence.json`.

The source fix is limited to the comparison harness and its workflow, based on `e5880c9f629a67aa230e99a175fc57dbdf976df5`. It selects exactly one whole `(bytes, sha256)` pair after the original native verifier. Unknown containers, SysV-only, crossed size/digest pairs, and wrong types are rejected. The preparation report names the historical identity and two allowed variants, with no selected execution container. The actual comparison and CI receipts record the selected container's real digest and size. The historical digest is never substituted for a new run's actual digest.

`selection-controls.json` records ten executed selector controls: three accepted configurations representing two distinct containers, and seven rejections. It also records ten parsed shell blocks and a complete-module AST comparison proving that only the declared container constants, selector, report fields, and admission assertion changed. All original cases, guards, counters, replay logic, native verification, full text, five exports and stack checks remain. Independent review confirmed the same two-file boundary.

## Retained artifacts

The 79,649-byte `complete-evidence.tar.gz` retains all four actual shared libraries, the original object, the current and historical native reports, and the original historical summary and driver. `archive-manifest.json` authenticates all nine complete members. Run `python3 -B verify_archive.py` to reread every retained byte without extraction or execution. The original failed Linux-reference attempt remains in the integrating agent's prior campaign directory; no failed report is rewritten here.
