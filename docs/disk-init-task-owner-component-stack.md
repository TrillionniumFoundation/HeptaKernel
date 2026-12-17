# Initial owner and guard component stack bounds

The original four-object owner-start analysis image and the original standalone guard image were read without loading or entering either image. Their original compiler and static-link receipts remain separate evidence. This task ran one fixed objdump observation for each existing image, followed by the unchanged original stack Analyzer. No compiler, linker, HIA source interpreter, native entry, provider, prelink entry, native library or guest ran during this task.

## Measured bounds

The incoming-call column includes one eight-byte return address. The last column uses the original conditional policy, `3 × incoming-call-inclusive bound + 4096`.

| Export | Component bound | Including incoming CALL | Required component capacity |
| --- | ---: | ---: | ---: |
| `native_disk_init_task_owner_start` | 7,752 | 7,760 | 27,376 |
| `native_disk_init_task_owner_preflight` | 5,080 | 5,088 | 19,360 |
| `native_disk_init_task_owner_publish` | 2,760 | 2,768 | 12,400 |
| `native_disk_init_task_owner_retire` | 4,968 | 4,976 | 19,024 |
| `native_disk_init_task_owner_guard` | 5,080 | 5,088 | 19,360 |

The owner-start image contains exactly the original start coordinator, original three-export owner object, retained context-start object and retained user-context object. Every complete text span and all four declared external CALL operands were independently bound to the existing image. All six public symbols retain their original offsets and sizes in both linked symbol tables. The complete 3,328 bytes of original HIALVW01 metadata are preserved in input order. The standalone guard retains its complete original text, one public symbol and all 352 metadata bytes, including parameters `[6,1,1,1]`, result u32 and effects 10.

The owner-start plus three owner-export closures contain 29 functions, 6,242 instructions and 133 direct CALL sites. Its complete text decodes to 6,246 instructions; four linker-padding instructions lie outside those function closures. The guard closure contains all four functions, all 1,060 decoded instructions and all 20 direct CALL sites in its exact standalone image.

## Additional owner-start call debt

The owner-start public wrapper has 120 bytes of caller debt at its CALL into the private coordinator. The private coordinator holds 1,000 bytes at each of its three imported calls. Its deepest route calls the original context-start export, whose transitive component bound in this same image is 6,616 bytes.

That route therefore adds `120 + 8 + 1000 + 8 = 1136` bytes above the original context-start child's bound. The combined owner-start component bound is `1136 + 6616 = 7752`; adding the external incoming CALL produces 7,760 bytes. These figures include each nested CALL return address exactly once. The preflight and conditional-publish child routes have smaller peaks.

## Exact analysis and evidence boundary

The original Analyzer source remains `21dc285a6edaff200e0207a59ad6c95a097646c6`, loaded through the exact `6e9e75f1a4e3293e481e36c28636c350fd8a39bc` helper. The original policy remains `69d99ca24efd3b8eae23675a713657bfe5342869`. No instruction, stack-merge, recursion, frame-access or capacity rule was relaxed. The analysis uses the original object spans, no assembly-symbol exceptions, no handoff terminal and a 262,144-byte analysis limit. The pure ELF and relocation reader is pinned to the previously frozen shared-frame checker; its main is never called.

The first observer/checker source and both original successful reports are preserved. A later source-only correction changed a conservative copied report flag from a constant `False` to equality of the actual decoded and analyzed instruction sets. The flag remains false for the four-object image because of its four padding instructions and becomes true for the standalone guard. The subsequent checker reads the exact original observation receipts, original observer bytes and complete stdout/stderr streams; it has no subprocess path. The original numeric bounds, function records, CALL records and path closures remain exactly equal. No objdump, compiler or linker invocation was repeated for that correction.

The final owner-start report is 176,106 bytes, SHA256 `2b4f6e6505658985d60d03c01356db36ec74201a7b0d93bf7cad76f60e2e7c99`, Git identity `7374857e3a63629b062b7ebcda5b4b9d1ddbc07f`. The final guard report is 46,082 bytes, SHA256 `695e163e073d20cd9e37e668f711ec5295253eb6b1356354dcbc28d059112750`, Git identity `d9f2041778d8dd2b9ae49121fed3460ff0382e91`. Original reports, raw observations, decoded transcripts, exact inputs and the comparison receipt are retained with byte identities in the evidence delivery.

These are conditional synchronous component bounds. They do not establish the actual owner allocation, current-task or MM authority, exclusive ownership, conditional-publication preconditions, actual call-site integration, architectural return, interrupt nesting or full runtime stack capacity. The owner-start source remains a separate coordinator from the closed three-export metadata object. The guard validates its declared record and scalar-observation relations; a small stack footprint does not turn those observations into authenticated kernel authority. UD2 terminates this analysis before exception entry. Existing ABI and valid-root assumptions remain required. Full Linux acceptance remains `HOLD`.
