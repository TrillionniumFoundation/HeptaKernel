# Three fixed scalar machine relations with verified analysis loading

This directory retains actual static results for the unchanged original RLIMIT_DATA, mmap-hint and brk-preflight objects. It also records the exact Python analysis-source loading repair. The analysis core and three fixed entries are the same four source blobs independently reviewed before these invocations.

| Component | Original text bytes | Decoded instructions | Complete symbolic return paths | Path steps in report order | Depth below public-entry RSP | Footprint including incoming return |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| RLIMIT_DATA | 602 | 104 | 3 | 53, 95, 95 | 1,048 | 1,056 |
| mmap hint | 586 | 100 | 3 | 49, 85, 71 | 968 | 976 |
| brk preflight | 822 | 139 | 4 | 55, 87, 129, 129 | 1,176 | 1,184 |

These are conditional symbolic results for exact original bytes under the reports' finite x86/SysV model and explicit code, stack and execution premises. The reported paths are not observed native calls. Stack figures exclude the outer caller's live frame, interrupts, exceptions, signals and architectural entry/return.

## Evidence contents

Each component subdirectory contains the complete raw `report.json`, the captured objdump version stdout/stderr and the captured full-text disassembly stdout/stderr. The static checker compares saved streams with captured bytes, rereads all 111 bound files and self-reads the final JSON before emitting success. Empty stderr files are intentionally retained.

`complete-legacy-comparison.json` records Python equality of the old data/mmap reports' complete `object_binding`, `original_complete_text_hex`, `instruction_decoding` and `relation` sections, including all path and memory journals. The prior report blobs are respectively `338f9ff05b8714198b817513ee8c38f81781378f` and `58f6be082873e5228ce6a27051a9fc352382adab`. Historical receipts remain attributed to their original source hashes.

`recovery-input-audit.json` records the explicit source/compiler/lock audit before these new checks. Data and mmap use CI source commit `dcd136b4b1cfef7d89c0909468bcae7c98613dd1`, runs `49773192304` and `49773193128`; brk uses source `005752efc0d7852be38e81b2ce5db5c955ac35d3`, run `49779073281`. Each is paired with a separately produced fresh local compile receipt. All original source pins, object hashes and four compiler-generation hashes remain unchanged. No old receipt is relabeled as a new run.

All three checks bind the exact original CI ZIP and compare its 51 selected native-component members byte for byte with the corresponding retained tree. This binds the selected component, rather than asserting semantic qualification of all archive members. Reports retain exact input paths, source/tool inventories and archive identities.

## Loading boundary

The core is 51,039 bytes, SHA256 `a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2`, Git blob `7e98daf8b3cde83c59f76d150f78b10fac9058ff`.

Each fixed entry reads this complete Python analysis source once, checks its literal SHA256 pin, and directly compiles/executes that immutable verified buffer. The same buffer is passed to the core and compared with source-file custody readbacks. The core and entry template are also bound at the end. There is no analysis-core bytecode-cache lookup. No cache fixture was created.

Each report explicitly records one Python analysis-source compilation. It separately records **zero HIA/native compiler invocations, zero native linker invocations, zero subject entries, zero subject native-library loads and zero guest runs**. Independently retained earlier compile receipts are inputs, not compiler calls made by this task.

Python, its standard library, the finite decoder/symbolic model, hashing and file-reading environment, and ordinary x86/SysV instruction semantics remain trusted. Objdump verifies raw bytes and instruction boundaries, not independent symbolic semantics. Unsupported instructions, paths, addresses, flags, calls or returns fail.

## Qualification limits

No runtime route is activated. No process metadata acquisition, resource-limit custody, lock protocol, physical allocation/publication, complete Linux acceptance or full runtime stack proof is qualified here. The brk primitive returns a private 0/1 early decision, not a syscall break value. The mmap primitive supplies the pinned non-fixed hint transformation only.

The files and their exact Git/SHA256 identities are listed in `delivery-manifest.json`. They were preserved as unreferenced blobs and fully read back; this subtask did not move repository refs.
