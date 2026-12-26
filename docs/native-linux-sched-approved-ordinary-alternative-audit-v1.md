# Approved ordinary numerical same-ABI alternatives: static witness vs strict eligibility

This read-only audit uses only the approved ordinary source metadata and existing #439 candidate receipts. No unapproved source/object bodies, new compiler invocation, linker, caller or production action. It is not a new global provider selection. Fixed #434 head 5a02f6e29d3b6f334760462111fe8ca3a13ac410 supplies 25 remotely verified metadata paths (source index/shards, selected witness, witness identity, static proof and component inventory). The frozen static witness has 459 approved source records, selects 381 unique source blobs covering 1042 unique names, with 58 #439 approved source records and 55 selected. The selection objective is name coverage/exact prior object identity, **not** the strict 16 KiB stack gate, and the witness explicitly claims no new whole-graph link or kernel caller.

Its same-ABI #439 alternatives contain four export names in three mathematical contracts:
- CRC64 BE/NVME selects one exact alternate source providing both names. Its strict stack + actual guard receipt passes; the original typed graph is historical HOLD.
- Adler32 selects one strict alternate source. Its historical typed graph remains HOLD.
- xxh64 selects one alternate source that still fails the strict stack formula, as does its original candidate. It is in the 274-source component classified HOLD_LARGE_COMPONENT_NO_LINK, not a newly linked whole graph. This is not a contradiction in the static witness, but that export must not be counted as strictly eligible.

The later #439 delta-v4 contains seven further same-ABI groups (14 source versions, all absent from that fixed old witness). Five have an exact alternate satisfying both strict stack and actual guard; word-mask chain and word-vector shift have no qualifying version. All historical and current same-name alternatives remain mutually exclusive.

Across this precisely bounded audit there are **10 alternative contract groups, 11 distinct export names, and 7 strict-eligible source versions covering 8 export names**. The three blocked groups are xxh64, word-mask chain, and word-vector shift. The 1042 static names are not a strict-admission count; the same-export variants are not extra original implementations. The old #439 actual opt-in union's declared entries have zero intersection with these conflicting export names. No existing selection is modified, no production approval is granted, no actual original kernel replacement is claimed. Overall strict global selection remains HOLD.

Replay the read-only audit against the exact fixed remote #434 metadata snapshot at a supplied directory:
```
python3 tools/audit_native_linux_sched_approved_ordinary_alternatives_v1.py \
 --p1-metadata-root /path/to/fixed-p1-snapshot
```
