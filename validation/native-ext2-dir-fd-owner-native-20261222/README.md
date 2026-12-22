# Native typed ext2 directory FD owner

This increment adds a native HIA owner for resident, immutable ext2 directories. It preserves the original 8,992-byte canonical FD/OFD/inode layout and reuses 92 complete original helper bodies by checked symbol renaming. The new typed OFD sidecar binds the external ext2 inode and directory cursor. An unchanged coordinator imports the original linear mapper, snapshot converter and linux_dirent64 emitter.

## Actual execution

The original campaigns are separate real native executions:

| Cohort | Owner entry calls | Compiled semantic controls | Native gate calls | Compiler invocations | Guest boots |
| --- | ---: | ---: | ---: | ---: | ---: |
| Diagnostic before R1 | 0 | 0 | 0 | 1 | 0 |
| R1 native | 452 | 3 | 4 | 17 | 0 |
| R1 saved native replay | 452 | 3 | 4 | 0 | 0 |
| Final R2 native | 453 | 3 | 4 | 17 | 0 |
| Final R2 saved native replay | 453 | 3 | 4 | 0 | 0 |
| Total retained execution | 1,810 | 12 | 16 | 35 | 0 |

Saved replay executes the actual retained native objects again, then compares its complete JSONL journal with the original. It has no new compilation. The independent root review adds no native execution, compilation or guest credit.

Final R2 comprises 215 selected calls, 32 continuous lifecycle steps, 13 capacity steps, 88 maximum-directory walk calls and 105 real-image walk calls. Seven complete walks contain 1,026 maximum-directory records and 249 original real-directory records. The three real images are the existing complete 1 KiB, 2 KiB and 4 KiB block-size fixtures. This campaign performs no new ext2 mount, Linux syscall, e2fsprogs command or toolchain bootstrap.

R2 adds the explicit case where dup2 replaces the final alias of another directory. Its HIA source, ABI and support program are byte-identical to R1. The complete prior journal matches the final journal except for that added case and the consequent owner ordinal shift.

## State, ABI and lifecycle

The three six-register-word exports are native_ext2_dir_fd_init, native_ext2_dir_fd_open and native_ext2_dir_fd_dispatch. Their roots are an immutable image, a 1,336,192-byte context, and a separate 4,096-byte resident output. The context contains the untouched canonical layout, eight typed OFD rows, a complete canonical mirror, private output staging and the original coordinator workspace.

Initialization adopts live regular descriptors and refuses reinitialization. Open selects an ext2 inode under the documented read-only directory flags and uses the original lowest-free FD/OFD allocation. This entry does not resolve a pathname. Dispatch covers the qualified close/dup/dup2/dup3 paths, typed directory rewind/tell, and bounded getdents64 through the original provider graph. Directory carriers cannot fall through to old regular-file data operations.

getdents64 uses low32 fd/count and a maximum count of 4,096. It consumes the provider's actual cursor on positive, zero and negative returns. A changed cursor at terminal generation refuses before publishing canonical state, typed state, mirror or output; an unchanged cursor need not advance generation. Output is published after the cursor transaction. The independent tests cover tombstones, EOF, invalid metadata, capacity, shared and independent OFDs, final-close/reuse, replacement, boundary counts and generation exhaustion.

Exclusive ownership for the whole lifetime and the same immutable image are external preconditions. The mirror detects current byte disagreement; it does not prove a no-bypass history or rule out every ABA restoration. Raw user addresses are not used by this resident output interface.

## Whole-byte and loaded-code evidence

Each entry observes the complete image, context and output, plus the entire three guarded memory mappings. Native and saved journals are byte-identical. All 81 final source inputs and their captured copies are reread. Each subject and mutated HIA object has two actual identical compilations. The original Core gate is compiled once for each native cohort; all four graphs are admitted and called.

The positive graph contains five HIA objects, five rel32 import edges and seven exports. Complete original .text bytes and resolved call sites are bound to the linked and loaded image. Each of the three separately compiled semantic controls changes one precise owner behavior: cursor commit omission, publication before generation admission, or retention of a final directory binding. They retain the same original helper-body constraints.

The raw archive is 7,081,352 bytes, SHA-256 4d5c6adbef4500f40e248a02ec906f97811591f0c1fcd9d14aebfae2cbe92f9b. It has 4,298 regular members: one manifest and 4,297 original payload files totaling 58,130,147 bytes. Both cohorts, diagnostic, source copies, commands, tool identities, journals, buffer captures and all four execution streams remain intact.

The root reviewer independently checked every archive member and original file, all 35 compiler records, all four five-object linked graphs, all 456 final journal rows, and all seven full walks. It recomputed every complete expected context and output, using each actual prior context as the next request's retained state. It also rehashed the recorded complete guarded mappings and compared the final journal to the earlier cohort. Its review blocks subprocess and dynamic native loading while using pure verification helpers. Original loaded-memory observations are retained evidence, not a new root native replay.

## Files and remaining integration

summary.json and readback.json retain the original publication observations. root-review.json and root-review.py retain the independent review. root-source-readback.json separately verifies the six original source tests and all 16 source-packet archive members; that historical packet remains under validation/native-ext2-dir-fd-owner-source-20261222.

The companion runtime-interface-review.md is a source and ABI review only. Its source manifest binds 40 complete existing files. The old 256-page workspace does not admit this 327-page context. The existing checked usercopy terminal still requires its original resident stage at system_context+66016 and retains its kernel-address contract. A future captured-frame perimeter must fit six register words, enforce one canonical FD authority, and decide cursor publication only after the checked copyout transaction while preserving legitimate negative/zero directory progress.

The resident component is qualified here. Physical workspace admission, a real owner guest, CPL3 copyout, pathname openat, all default FD mutation routes and default-image promotion remain separate work. No full Linux acceptance gate or syscall completion status changes in this increment.
