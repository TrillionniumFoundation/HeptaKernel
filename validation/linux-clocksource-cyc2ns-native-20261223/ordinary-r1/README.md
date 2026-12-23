# Ordinary native clocksource_cyc2ns

This capsule retains the single completed ordinary build, guarded host campaign, and saved-data replay for native_linux_clocksource_cyc2ns_v1. Its source checkpoint is 39ee5aac1ac4ab8b021be2b36fb4f56fb91d590a. The prior 14 leaf source controls and 92 integration controls remain separate; neither suite was rerun.

## Contract

Three supplied raw u64 inputs carry cycles, multiplier, and shift. Multiplier and shift use their low 32 bits. The mutable output view must contain exactly eight bytes and the normalized shift must be below 64. Success multiplies with u64 wrap, logically shifts the product, writes all eight little-endian result bytes, and returns zero. A rejected shape or shift returns raw u64 EINVAL and preserves the entire output allocation.

The ABI is parameters [1,1,1,7], five flattened words, result 1, effects 12, contract 1. It has one object, one export, one 352-byte ABI record, no imports, and no relocations. There is no clock device read, task state, privileged execution, guest, default-runtime integration, or completed clock syscall. Full Linux acceptance remains HOLD.

## Actual execution, counted once

| Stage | Original durable job | Result |
| --- | --- | --- |
| Preparation | 1a2a355bbc9-d253-13a27 | 96 source files, 53 AST Python files, 9 qualified tool files; no project import |
| Build | 1a2a35954c5-d253-13a7d | 2 Disjoint subject compilations, 1 Core gate compilation, 1 ordinary gate call, 1 decoder; no subject load or call |
| Host | 1a2a3613621-d253-13b31 | 4,964 cases at each alignment 0 through 7; 39,712 completed calls and 1 sealed subject load |
| Saved replay | 1a2a365a4c0-d253-13b97 | All 39,712 original results rechecked; no new compilation, decoder, gate, library load, or subject call |

All jobs have original authoritative exit zero. Complete stdout/stderr counts are 293/0, 110/0, 113/0, and 112/0 respectively. Requests, start/terminal responses, durable job directories, and full stream bytes are retained. Original MCP JSON strings retain all wide decimal values.

The host compared 3,004,784 complete root and guard bytes. Original observations.jsonl has 39,712 rows and journal.jsonl has 79,424 paired started/returned events. Pure packaging readback measures 38000 zero returns and 1712 EINVAL returns. Every rejected root remains unchanged; those complete spans total 135784 bytes. The census also compares each case's raw arguments, return, and output bytes across all eight alignments. It does not rerun a project oracle.

## Binary and stack binding

The 2,944-byte object SHA256 is 1352c8e7fb23af5b5861120df9935a601409d9384a050b11c5822beea0ff9ca8. The 13,552-byte library SHA256 is 9e8a98026c03316f5f17c415c20f34bb0697e4f6f21cc76fcda3c2b50e29bd15. Their complete 1,831-byte text and 352-byte ABI sections are equal. Complete text SHA256: fcfb7e69779171e4fef1f54605a4495f6019e8a3d488218f4aec0dcc7d215e11.

The export offset is 5,838 and text base is 4,096. The host binds its actual sealed load base, whole loaded text, and export address to those offsets. The ordinary gate library load and standard ctypes initialization during static admission are separately recorded; subject load attempts remain zero until the host stage.

The unchanged policy is 3 * (body_bytes + 8) + 4096 <= 65536. Here body_bytes is 1,640 and required_stack_bytes is 9,040. The full original decoder stream and exact compilation, GNU-hash link, and nm receipts are retained.

## Complete preservation

raw-evidence.tar.xz contains the complete frozen source tree, nine qualified tools, preparation/build/host/replay directories, raw JSONL, original job files, MCP records, whole-binary read responses, and review inputs. Original modes are retained. Preparation also contains byte snapshots of Python, ld, nm, and objdump.

manifest.json binds every member to original path, bytes, SHA256, Git identity, and mode. readback.json records full decompression and member comparison. summary.json separates every execution stage. The archive's original-data-census.json records the structural observation census. Limits are 2,048 regular members, 32 MiB per input file, and 128 MiB total payload.

The complete 14,024-byte clocksource_delta pack parent and explicit whole-file inverse are retained, as is the 23-edit preparation inverse. These are compared as string data, never executed. Original observations are archived without reserializing wide integers through JavaScript.

## Retained failures and scope

No producer stage failed or was repeated. A cached-byte JavaScript ELF reader initially used .buffer on a plain byte array and raised TypeError. It was corrected locally using the same bytes; no compiler, decoder, binary reread, or subject call was repeated. The original failed reader and corrected result are retained. Pack-draft tool inputs interrupted before dispatch and an abbreviated Git lookup refusal are retained as orchestration records, without execution credit.

The separate integration source-r2 capsule preserves its original failed source attempt and corrected success. This capsule does not alter those records. It qualifies only this bounded supplied-value numerical entry on the recorded host and fixed toolchain, without advancing hardware, runtime, syscall, guest, or full Linux status.
