# Exact-source static contract leaf for ktime ordering

This revision adds a pure contract checker for the published three-export order leaf. No shared file is changed. It does not enable a new native component, qualify an ELF, invoke a gate, or authorize loading or execution. The source controls are synthetic data and source checks; their request is supplied separately for review before execution.

## Fixed source and contract

The source checkpoint is `2fea0e62c13007998ffc33cd78e9dc3788e9c602`. Both complete input files must match their length, SHA-256, and Git blob identity:

| Input | Bytes | Git blob |
|---|---:|---|
| `src/linux_ktime_order_v1.hepta` | 1,589 | `75c9d406932ce08f9b860eca087eb98d181d1707` |
| `compatibility/native-linux-ktime-order-v1-abi.json` | 5,078 | `327b01bd195d4e446e854519caeed5394ee3a0f4` |

The helper also compares the complete supplied JSON tree with the pinned ABI. Types are exact: Python `True` cannot replace `1`, a float cannot replace an integer, and a tuple cannot replace a JSON list. Metadata-only equivalence, a whitespace-only ABI rewrite, or an unrelated provenance edit does not satisfy the whole-file identity.

| Export | Parameter codes | Result name/code | Effects | Register words |
|---|---|---|---:|---:|
| `native_linux_ktime_compare_v1` | `[1, 1]` | `u64` / 1 | 0 | 2 |
| `native_linux_ktime_after_v1` | `[1, 1]` | `bool` / 5 | 0 | 2 |
| `native_linux_ktime_before_v1` | `[1, 1]` | `bool` / 5 | 0 | 2 |

The ordered result codes are exactly `[1, 5, 5]`. All three metadata rows have kind 2, calls 0, and contract 1. There are zero imports and zero buffer roots. The expected metadata section extent is 992 bytes: 32 header bytes plus three 320-byte records. The comparison's negative one remains raw `18446744073709551615` data. The two predicates retain true bool metadata and complete-word canonical returns `[0, 1]`.

## Leaf interfaces

`pinned_order_records(contract, source_raw, abi_raw)` validates the two exact immutable byte strings and the complete ABI tree, then returns fresh metadata rows in the existing ordinary observer's eight-field layout.

`validate_order_metadata(records, contract, source_raw, abi_raw)` additionally validates every supplied, already-parsed row in order and with exact scalar/container types. It returns fresh expected records and never changes caller inputs.

The leaf imports only Python `hashlib` and `json`. It has no path reader, builder, ELF parser, decoder, loader, or command-line entry. It is not an ELF verifier. The caller remains responsible for canonical paths, frozen file modes and byte inventories, the original compiler/tool identities, complete ELF structure, actual exported symbols, full `.hia.abi` contents, zero imports/relocations, complete linked text, the original gate, and every export's unchanged stack rule.

## Future shared wiring, not applied here

The reviewed shared baseline is `tests/linux_time64_native_static.py` at Git blob `f35fbd365b74aee64bee537506972db2cf6636d0`. Its existing bool branch admits only the exact five-export jiffies source/ABI; order cannot pass that branch.

A future reviewed change can select order only when `contract['source']` equals the fixed order source path. A dedicated wrapper must read the two pinned paths from the same canonical repository root, reject symlinks/path aliases, and call `pinned_order_records`. The complete returned rows must equal the requested composition before any per-record guard. The order branch must compare each record with its fixed corresponding record; it must not replace the existing guard with a general `result in (1, 5)` rule.

The original jiffies identity checks, five signatures, and homogeneous result-code-5 guard remain intact in the separate fallback branch. Every other source continues through the existing u64-only branch; an arbitrary mixed-result component remains refused. The preparation evidence contains the complete original composition, two exact positional replacements, the proposed wrapper, and an invertible future composition as data only. It does not install or execute that proposal.

Future source closure collection must explicitly include this new helper and both pinned order data paths, in addition to the existing shared helper and its current dependencies. A future native observer must capture every result as raw u64, require predicate returns to be exactly 0 or 1 before comparing the oracle, and preserve comparison negative one without bool conversion. None of those future build or host steps is credited here.

## Pure controls and current status

The 22 proposed controls use the actual pinned HIA and ABI, independent literal expected rows, complete-file and complete-JSON mutations, export/signature/type mutations, strict canonical-result checks, observed metadata mutations, input/return alias checks, and AST checks that the leaf has no I/O or project execution entry. All mutations remain in memory. The isolated auditor records actual test counts, full streams, source reads/modules, and every original file's bytes and mode before and after. An early barrier refuses child processes, network use, ctypes, and subject loading.

At source preparation, the controls are unexecuted and await the parent review of their exact request. This document does not claim a compiler acceptance, mixed-result native qualification, or native result.
