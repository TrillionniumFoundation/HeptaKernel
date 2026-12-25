# Eight exact replacement whole caller paired cost

Two fresh observations use the unchanged original 128-row checked ordinary numerical caller, with exact pinned HIA configs and the original C bodies and generated tables independently built in two roots. O0/O2/UBSan reference and all malformed/empty controls pass; independently rebuilt C ELF bytes match for all three profiles. Each observation executes 245,760 timed checked calls covering 86,535,936 supplied bytes. Semantic evidence for all eight replacements is separately retained.

Paired median candidate/reference ratios (lower is better):

| comparison | A | B | interpretation |
| --- | ---: | ---: | --- |
| Eight vs old HIA | 0.348 | 0.333 | all 8 pairs favorable, approx. 65–67% shorter median time |
| Eight vs seven Gray | 0.963 | 1.014 | mixed pairs, incremental whole-caller speedup not established |
| Eight vs original C O2 | 9.084 | 9.755 | substantially slower, performance gate open |
| Seven Gray vs original C O2 | 11.885 | 10.367 | separate paired measurements, not an unpaired comparison |

A eight/Gray pair range 0.863–1.134; B 0.831–1.176. All raw times, checksums, identities and guard counts are retained in the immutable reports: A SHA-256 `17fab45dd3a774f3884220501c71090c94d511948e388c80f535e26544575afd`; B `367278fe9121f617436992b49d631459fc382e23a1ebc6b46919a672a7a0120a`. These are host-local anonymous numerical callers, not kernel performance, hardware implementations, or production acceptance. No threshold or cap changed.
