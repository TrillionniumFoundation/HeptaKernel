# Adopt the remaining nine ready-selector caller sources

This commit replaces 23 selected call targets in nine existing HIA kernel modules with the reviewed bit-scan selection logic. Six modules reuse the private pair added by the first caller batch; three append the exact typed selector/provider pair. Public exports, source profiles, guards and atomic operations remain unchanged. Of 206 existing functions, 183 are byte-identical and 23 change only the selected target.

The new data generator produced the exact nine candidate files, and each complete source was compiled twice by the fixed HIA kernel compiler. All eighteen original calls exited successfully. The nine whole object pairs are equal; one set contains 476,296 object bytes and 470,438 text bytes. Independent data review checks complete ELF metadata, exports and full text identities. All 138 original files and 11,948,578 bytes are retained under `../ready-selector-next-nine-module-pairs-8180/actual-01/`.

The matching source-composition helper and exactly 23 object-digest literals in ten tests are adopted atomically with these sources. Full forward and inverse checks preserve every other test-source byte. The helper completed thirteen pure data calls: ten returns and three expected refusals. The first observer's pre-call parser failure remains recorded. Old test scripts, generated target code and guests were not executed.

The complete new 73,120-byte stack object differs in exactly three rel32 operands, twelve bytes total. All other bytes, 33 frames and 42 direct machine calls are unchanged. Independent data analysis and ROOT review agree on a 15,136-byte normal-call bound against the 15,352-byte declared limit; the path through the new selector uses 13,568 bytes. This assumes a synchronous nonnested call, intact control flow and caller memory disjoint from the active stack. IRQ, exception, callback, alias, physical-guard and runtime requirements remain open. Complete independent originals are in `../ready-selector-next-nine-stack-data-8180/`.

The pure unsigned source checker passed locally and in the original first-attempt [GitHub run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50452254202). It covers all 2,080 valid count/cursor pairs and all 64-bit masks, plus the full unsigned guard relation. Both observations use the same checker; they do not establish compiler or atomic-scheduler correctness.

The first eleven-source batch and this nine-source batch cover fourteen distinct module paths, with six paths changed in both. The earlier ready-claim adoption is separate. These actual source changes and original compilation results leave all seventeen whole-Linux gates open. The broader final family call audit is a separate follow-up.

`adoption.json` binds every source, helper, test, object and supporting result by complete identity.
