# Six-frame reservation: complete two-object static proof

The final owner has an actual closed two-object compile/link result and separate complete stack proofs for reserve, abort and handoff. The maximum standalone invocation is **18,640 bytes**, including its external return address. The unchanged policy of three times the bound plus 4,096 bytes requires **60,016 bytes**. Both the 65,536-byte diagnostic and the existing 262,144-byte syscall/IRQ capacity pass this standalone calculation.

Runtime qualification and default adoption remain false. No generated owner, PMM object, linked library, native admission gate, physical-frame operation or guest was executed. No five-object or eighteen-object numerical result is inherited.

## Frozen source and actual outputs

The owner is the corrected source from ee0821ca57f002cb78237666c0f2d8c3563b0420, integrated with its source evidence in cab94a0b8b0b4cee95528550bce7ad690c70fceb.

| Input | Bytes | SHA-256 |
|---|---:|---|
| Owner HIA | 65,227 | d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80 |
| Authoring generator | 19,569 | 847d59ab4c95b06a13dd0dddb86f06dd762aa60df52429ffd24f2b3e35e74375 |
| ABI contract | 6,042 | 47ea2dba4a1621b08beab35d9a6deb8d8b3eb7c08d1f841d9308d4d56128886f |
| Original PMM HIA | 64,581 | d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c |

The owner retains all fourteen initial-six helper bodies with only private um_ to xr_ renaming. The provider uses the existing adapted_source("pages"): linked-views header and public definition name change, with its original body preserved. There are twenty owner and fourteen provider HIA functions.

The admitted disjoint and views compilers each ran twice on complete frozen stdin under exactly {"PATH": ""}. Each pair produced identical whole objects and empty stderr. The actual build retained 274 source inputs and 290 artifacts, and read back the complete source closure.

| Actual output | Bytes | SHA-256 |
|---|---:|---|
| Owner object | 49,320 | d97ac0232f43fc4f4604d4718bfa20adf93464fe64e38bd8c8c0d70d4d147704 |
| PMM object | 27,688 | e302b7c3687e6e12a050c02193689c1899ce2af2e7cccf0f29883ccf8cb8a3d7 |
| Linked image | 84,672 | 3a3ffe5ffd2788dc84e5080c2a7fe75380ca66ab0e6e218eb1f407bb8291a1b4 |
| Complete linked text | 73,634 | a38b891584dd7a94f487a61aa8b314f92b9a06d7e6dd202d731d1219ed2ef829 |

Both link inputs were immutable memfds with seal mask 15. The link uses -shared -Bsymbolic --no-undefined -z noexecstack. All five ordinary ABI records, the sole external rel32 target, complete native text and full concatenated ordinary metadata are bound.

## Ordinary-only metadata and retained failures

Attempt-03 completed the four compiles and link, then correctly retained a FAIL report when the existing mixed-graph reader unconditionally accessed .hia.uabi and raised KeyError('.hia.uabi'). Both input objects and the linked output instead have exactly .hia.abi among their .hia.* sections: 1,312 owner bytes plus 352 provider bytes, concatenated without change. The final 1,664-byte metadata SHA-256 is 2cec3788bdb9a2d6720a444c9911527a489f8e743c1c1c4ec1665614be0e14d3.

The new two-object builder has a separate pinned linked_bindings definition. It preserves the original whole-text/rel32 algorithm and requires exactly the nonempty ordinary metadata. It rejects a present .hia.uabi even when empty. The eighteen-object reader is unchanged. The new checker selects only the frozen binder's pure reader functions; it never imports native transport modules.

Attempt-05 repeated all four compiles and the sealed link with this adapter and reached STATIC_LINKED. Its object and linked-image identities match attempt-03. The earlier failure remains a failure.

The original 65,727-byte owner source, SHA-256 b5a003f435f28cd14598bcb34ad044ce8d45efd9f67c1662b5bb988665e33cbb, failed the actual disjoint compiler with exit 2 and empty streams. The corrected generator removed six unreachable error blocks. The [original refusal capsule](../validation/exec-frame-reserve-compile-refusal-v1-20261231/README.md) retains the complete setup/refusal evidence. No later result relabels that refusal.

A Git fetch was cancelled before the next build began. The final two tool files were read back completely through GitHub and installed in the isolated checkout. The source-checkpoint receipt records the checkout parent, exact changed paths and published checkpoint 64b9d42136740b9769a117aa3222ceec4f80d001. A diagnostic-only Git-header encoding typo is preserved with its explicit correction; SHA-256 and ELF comparisons were unaffected.

## Complete independent stack bounds

The original 33,004-byte Analyzer and 2,251-byte policy remain pinned. Their SHA-256 values are respectively 5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb and a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972. Each public export receives a fresh analysis of the complete actual text.

| Entry | Entry bound | External return | Invocation maximum | Policy requirement | Margin at 65,536 |
|---|---:|---:|---:|---:|---:|
| reserve | 18,408 | 8 | 18,416 | 59,344 | 6,192 |
| abort | 18,632 | 8 | 18,640 | 60,016 | 5,520 |
| handoff | 18,440 | 8 | 18,448 | 59,440 | 6,096 |
| PMM export, separately | 10,584 | 8 | 10,592 | 35,872 | 29,664 |

The owner entries return ordinarily; handoff is the lease phase transition, not a hardware stack switch. Abort determines the owner maximum. Its policy margin at 262,144 bytes is 202,128 bytes. These separate invocation bounds are never added together.

All 11,583 native instructions are covered by the union of the four exports. There are 38 native functions, 206 direct call sites, 192 synchronous UD2 sites and no uncovered native instruction. Two exact padding instructions bring the full decode to 11,585 instructions: 662e0f1f840000000000 at 0xc7c4, and 6690 at 0xc7ce. Their twelve bytes lie entirely between the two objects.

Reserve reaches 34 functions and 10,221 instructions; abort 33 and 10,184; handoff 33 and 10,088; the PMM export separately reaches 15 and 4,113. These overlapping counts are not summed.

The longest abort path has eleven functions. In order, its live caller debt plus internal return contributions are 128, 2,208, 3,792, 784, 1,136, 128, 3,920, 1,840, 2,304, 1,504 and 888 bytes. Their sum is 18,632; the external return adds eight bytes. The reports retain every address, object offset and matching call site. The two largest contributions occur in the PMM function at object offset 0 and owner function at offset 11,940. No private HIA name is guessed from a native address.

## Ownership review and caller obligations

Source review found the transition logic consistent with its explicit caller contract:

- Exact descriptor shape and pool validation precede payload writes. Reserve seeds its before snapshot from current official metadata and obtains the current free count from the original PMM reply.
- All six allocations are staged privately. Each stage checks the one-bit transition, count decrement, unchanged remaining bytes and distinct physical frames. Partial failure publishes no official allocation; private scratch can change.
- Reserve copies the completed official used prefix before publishing READY. Abort checks full official equality with the saved after snapshot, replays the original PMM from before, checks the recomputed receipt and after snapshot, then withdraws READY before restoring the before prefix.
- Handoff performs the same validation and changes the authoritative phase to TERMINAL_OWNED. Reserve, abort and repeated handoff reject that phase on the same authoritative root.

The work root is a caller-maintained **linear lease**. Copying old phase-1 bytes does not provide another valid authority, and those bytes do not automatically update when the original is handed off. The caller must maintain one authoritative root and exclusive nonreentrant ownership through abort or terminal settlement. Full-metadata equality is a conflict check, not a concurrency protocol.

Malformed current metadata can change private scratch during validation. Refusal preserves official metadata and the authoritative receipt/before/after regions as specified by the ABI; it does not guarantee that the entire work buffer remains unchanged for every malformed input.

The 12,288-byte pool, 4,096-byte metadata and 20,480-byte work roots are external storage, excluded from native stack depth. Their residency, provenance and complete disjointness remain caller obligations. Private materialization aliases must retire before abort. After handoff, terminal ownership must settle subsequent failure and lifetime cleanup.

These results exclude asynchronous exceptions, IRQ/NMI reentry, concurrent/DMA mutation and live mappings of privately owned frames. UD2 terminates a synchronous path; fault-handler consumption remains separate. The existing 16,384-byte fault capacity is smaller even than these maximum raw owner bounds. Neither a fault path nor a composed prepare/reserve/bind/terminal caller is qualified here. No budget or default route changes.

## Reproduction and refusal controls

Run these commands with python3 -I -S -B, using the existing admitted five-profile restoration and fresh outputs outside the checkout:

    tools/build_disk_init_exec_frame_reserve_static_v1.py --toolchain-root <selected-five> --output <fresh-build>
    tools/check_disk_init_exec_frame_reserve_stack_v1.py --evidence-root <fresh-build> --output <fresh-proof-65536> --candidate-bytes 65536
    tools/check_disk_init_exec_frame_reserve_stack_v1.py --evidence-root <fresh-build> --output <fresh-proof-262144> --candidate-bytes 262144
    tests/test_disk_init_exec_frame_reserve_static_proof_v1.py --evidence-root <fresh-build> --output <fresh-controls>

Exit 0 means STATIC_STACK_PASS. A completed capacity rejection is exit 1 with MARGIN_INSUFFICIENT. Invalid evidence yields FAIL and must not be classified as a margin rejection.

All eleven data-only controls passed: an intact relocated graph, a calculated 16-byte margin rejection, unknown builder, same-size edit to its success path, changed compiler stdout, changed stdin, changed native text, changed ordinary metadata, present empty .hia.uabi, missing .hia.abi, and a real XOR instruction in the object gap. Mutated copies update ordinary manifest hashes so deeper pin, stream, text, metadata and padding checks are exercised. Refusals acquire no numerical bound or complete-input-readback success. The original actual build is read back unchanged.

The [complete static capsule](../validation/exec-frame-reserve-static-proof-v1-20261231/README.md) retains all successful build inputs/outputs, both capacity reports, the original reader failure, all control copies and streams, the full decoder output, original Analyzer/policy and all five selected compiler payloads. Its restorer writes inert regular files and verifies all bytes and modes. The relocated positive control confirms that original host absolute paths are unnecessary for read-only proof replay.
