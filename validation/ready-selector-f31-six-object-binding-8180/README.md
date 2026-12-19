# Six original f31 object bindings

The new saved-data reader completed with original terminal `c9bda0`, exit 0. It binds six existing HIA source modules and both of their original compiler outputs to the fixed complete f31 function and f38/f39 helper pair.

## Observed byte relation

All six f31 bodies occupy text interval `[56698, 58697)`, 1,999 bytes. Removing only the four-byte signed displacement operand of the sole CALL yields the same complete normalized body. In the five nonreference objects, only two bytes of that operand actually differ; every other byte is equal. Each signed displacement reaches the unique matching 1,998-byte f38/f39 pair, which is byte-identical in all six objects.

| Module | Whole object bytes | f38 entry | CALL bytes |
| --- | ---: | ---: | --- |
| `dispatch_compose` | 66248 | 63502 | `e87f160000` |
| `dispatch_failstop` | 69192 | 66444 | `e8fd210000` |
| `frame_content` | 73656 | 70911 | `e870330000` |
| `restore_select` | 72256 | 69505 | `e8f22d0000` |
| `stack_bounded_dispatch` | 73120 | 70373 | `e856310000` |
| `terminal_dispatch` | 68512 | 65767 | `e8581f0000` |

Each complete archived source agrees with the current identity in `../ready-selector-f31-source-contract-8180/family-bindings.json`. All 18 complete f31/f38/f39 source bodies agree with the reviewed common source contract. Both complete original object outputs agree byte for byte within each module.

## Original data and custody

The reader checks all 16 base64 parts, the whole 2,981,615-byte gzip archive, and every one of its 138 regular members (11,948,578 member bytes) against the existing manifest. It reads the tar structure in memory and writes only six mode 0600 object data copies and a report. No compiler, target, guest, archived producer or other input code is executed.

The report retains every member identity, 19 complete input identities, complete source/object/text/fragment identities, signed target calculations, and complete method/input postread equality. The original terminal and full streams are in `original-execution.json`. The report blob is `a15b5e7883fc84c66d4225d1720b3b823c594941`.

## Qualification boundary

This establishes source and object byte relations. Transferring a complete fixed f31 refinement requires its successful base-function proof and an explicit code-location relation for the moved helper and return address. Byte matching alone does not establish entry reachability, surrounding functions, memory mappings, interrupts, boot, general compiler correctness or whole Linux compatibility. All 17 whole-system gates remain open.
