# Fixed caller prefix proof, flags and bytes joined

The saved prefix value proof, independent flag-origin result and raw byte decoder now agree at every covered instruction and edge. The new join completed with original terminal `fc854e`, exit 0, complete stdout 469 bytes and empty stderr. Its complete 21,849-byte result is `34440d10eea8b179591c898ed212b6f43c9829e6`.

It accounts for 760 instructions over 4,675 bytes, 12 HIA blocks, 30 local paths, 781 CFG edges, and all 118 path-specific CF/ZF reads at 43 sites / 46 instruction-flag pairs. Every symbolic writer belongs to the independent must-defined origin set; the union of writers agrees exactly for each pair. All raw instructions occur in the saved traces, with exact operation and boundary fields. The comparison also rereads the ten original proof inputs in full.

This joins the three independently framed saved records; it does not repeat arithmetic proof or invoke their producers. The frozen source is `7bd4dea63dec622f6762f57e2577b95198fc7973`; its complete source peer is retained in the independent prefix review. Input identities and the original process terminal are in `original-execution.json`.

## Complete proof preservation

The 7,703,042-byte prefix proof is retained as the original archive member `data-01/prefix-proof-result.json` in the [author packet](../ready-selector-caller-prefix-refinement-8180/README.md). ROOT reconstructed the complete gzip from all five Git base64 parts, then independently read all 19 regular archive members and compared them with their complete original files. All 10,489,510 member bytes agreed. This separate standard-library data read completed in `3e9658`, exit 0. It extracted no files and invoked no project method.

The [independent review](../ready-selector-caller-prefix-independent-review-8180/README.md) retains the complete source review and a separate saved-result audit. The [flags packet](../ready-selector-caller-prefix-flags-8180/README.md) retains original `0dc835` and the complete flags result. None of their original invocations was rerun to obtain this join.

## Qualification

The fixed prefixes now have a connected conditional HIA-to-machine value relation and defined CF/ZF sources. The stated physical memory, code mapping, stack, nonaliasing, normal-access, CET and asynchronous-interference premises still apply. CALL effects, caller suffixes, CAS/IRQ, concurrency and whole-kernel acceptance remain separate obligations. All 17 whole-system gates remain open.

The historical source-domain note is unchanged. The accompanying `shift-domain-machine-bridge.json` records the later composition of its nine source shift domains with this actual prefix relation; it preserves the standalone f31 count-zero trap and the narrower guarded upstream call contract.
