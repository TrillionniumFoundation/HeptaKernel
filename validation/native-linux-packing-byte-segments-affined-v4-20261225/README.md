# Same-CPU paired comparison of three validated scalar byte-segment alternatives

This is a follow-on cost-only measurement for the three already separately qualified ordinary copied-byte candidates. No implementation, admission check, corpus, ABI, or previous receipt was changed. The exact pinned source/object identities, C bodies and common checked caller are identical across pairs. The three prior strict reports are pinned; the v1/v2/v3 strict pack/unpack bounds remain respectively 14,344/15,688; 14,968/16,360; 14,296/15,640.

Both rounds run fresh processes all inherited from single allowed CPU 8 using taskset (not exclusive CPU reservation; unrelated activity/hypervisor load may remain). All six pairs use two full ABBA/BAAB blocks per round, with 3,328,128 timed checked scalar calls plus 92,448 independent precheck calls per round on all 2,889 original defined scalar rows. Both rounds use identical corpus and result checksums. Field functionality remains linked but is not timed.

Hot paired median improvement factor (first / second round; greater than 1 favors the second candidate):
* v1 to multiply-reflection v2: 1.163 / 0.992 (mixed); first pass 0.974 / 0.905 (both slower).
* v1 to conditional-reflection v3: 0.848 / 0.949 (both slower); first pass 0.801 / 0.953.
* v2 to v3: 0.942 / 0.835 (both slower); first pass 0.948 / 0.843.
* Original C versus v1/v2/v3: all remain slower, approximately 3.0–5.1 times depending on pair and round.

This more controlled evidence does not support the earlier apparent v2 incremental speedup as stable, and v2 has only 24 bytes strict stack headroom. Keep v1 the simpler, larger-headroom baseline for further already-approved pure numerical testing. No C-parity or target kernel acceptance is implied; no production adoption or replacement.
