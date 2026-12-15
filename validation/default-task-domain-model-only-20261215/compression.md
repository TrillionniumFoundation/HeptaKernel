# Complete inventory retention

The two complete original JSONL inventories remain unchanged on disk. Their compressed counterparts use `gzip -n -9 -k`: the gzip header has mtime 0 and stores no original filename. No model or subject was rerun during compression.

| Model | Original bytes | Gzip bytes | Original SHA256 | Gzip SHA256 |
|---|---:|---:|---|---|
| Owner | 3479143 | 399642 | `d6975c848fb069d0e180ba4332739136b66b3aa3825958d62b6f45e0ef2ed451` | `a33c625ae11444970feef3e09daadf0d8097cb1b5c7bd7a60da9c1af977ecedc` |
| Paging | 11739802 | 681876 | `624d9f67b730ed61c4d2224208d0e059b6a781a4415df78ff347df3672766f21` | `220d276dc492861a3ffbd201629dd061af6b2019d744bc47451f1feb8d1ea90e` |

Both streams were decompressed completely. Each decompressed SHA256 equals its recorded original, and a separate full-byte `cmp` against the original JSONL returned 0 with pipeline error propagation enabled. This verifies storage transport only.

Remote retention may omit the two uncompressed JSONL files while retaining these complete gzip files and every other listed raw payload. `manifest.json` retains the original 34-file identities; `remote-manifest.json` lists the chosen transport files. The raw reports remain unchanged and say **MODEL_ONLY_PASS**, native/host/runtime qualification false, and 0 compiler/native/guest execution. The inventories are complete model rows, never native journals.

See [compression.json](compression.json) for exact paths, compression flags and readback results. No network request or Git ref update was made.
