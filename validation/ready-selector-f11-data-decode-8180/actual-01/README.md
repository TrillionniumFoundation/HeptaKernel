# Complete f11 raw decode: first original observation

The new fixed decoder c7ef7a67c520923963621590a006937a3cc18cc8 completed its only authorized observation as **2198e4, exit 0**, without a session. The frozen launch was 7b8b657939fd55a530e25f804f5013dd1cfdd96c: a cleared environment, Python -I -S -B, a 60-second TERM timeout and a further 5-second KILL grace. The process completed in the tool's reported 0.148469154 seconds. Full stdout is 1,272 bytes; stderr is empty; no failure marker was present after termination.

The actual report is **FIXED_F11_FULL_RAW_DECODE_AND_SAVED_LISTING_JOIN_PASS**, 1,119,459 bytes, SHA256 e4777d7e037fe5ec69077d0e29911757fa9b755296b062948ece1e02eacbd812, Git 8b58ec397e5e4be45fb1469dbef28a812cda8928. That complete Git blob was created and read back exactly. No decoder was rerun.

## Observed data coverage

| Item | Actual count or identity |
| --- | --- |
| Exact .text interval | [18083,20002) |
| Complete instruction bytes | 1,919 |
| Raw-decoded records and matching saved listing rows | 334 |
| Internal normal-control edges | 334 |
| Architectural terminal edges | 10 |
| Total graph edges | 344 |
| RET endpoints | 19921, 19961, 20001 |
| UD2 endpoints | 18940, 18996, 19062, 19094, 19691, 19723, 19795 |
| LOCK CMPXCHG encoding | 19811 |
| MFENCE encoding | 19879 |
| Internal CALL instructions | 0 |
| Finite negative data refusals | 352 |
| Whole input/source postreads | 6 |

All instruction lengths and fields were obtained from raw object bytes before parsing saved listing mnemonics or operands. Independent normalization of every saved f11 line matched the new raw-derived projection. The complete old listing, with the three previously fixed rel32 operand changes outside f11, also reconstructed the current complete text and inverted to the old complete object.

The exact current object is ee8035b0, complete HIA source d4de0687, and f11 HIA body 8bba1455 (2,657 bytes). The complete f11 raw-byte digest is 718253bf (1,919 bytes). The six HIA block names, five u64 parameters and u64 result, six checked shifts, one atomic operation, one fence and no helper CALL are bound as source structure.

The raw decoder and independent AT&T parser inherit 24 complete definitions / 30,514 bytes and 1,304 common-constant bytes from c225 unchanged. The observation verified that source relation, the five complete fixed data inputs and the new method's complete postread. The source-stage packet 17beb7a7 and independent peer 52f9186c remain separate historical records that preceded this one invocation.

## Qualification boundary

This result establishes fixed byte framing, typed operand/encoding metadata, complete graph coverage and saved-listing agreement. It does **not** establish HIA value equivalence, actual argument/frame/control correctness, concrete path reachability, target mapping, permission, physical nonaliasing, atomic outcome, atomicity, ordering, feature availability or normal return.

The six checked-shift UD2 sites and the separate alignment UD2 are retained. LOCK and MFENCE have encoding/access/flags annotations and normal-continuation edges conditional on instruction completion. No operand value is simulated and no target instruction is entered. A complete source-to-machine relation and any normal atomic/fence assumptions remain distinct subsequent work.

There were zero old project-method/decoder calls, compiler calls, object loads, CPU/target execution, atomic or fence executions, native units, guest boots or ref updates by this work.

## Complete original custody

original-execution.json preserves the exact initial/terminal tool record, launch, authorization, source peer, complete stdout/stderr, report identity and postread. The earlier source-only recipe and PREPARED_NOT_INVOKED launch record remain unchanged; the new execution record supplies the actual observation.

A new saved-data custody method completed separately as 6cbd42, exit 0 with empty stderr. It captured **18 complete files / 2,218,777 member bytes**, including all five data inputs, the actual decoder source, complete report, original streams, preparation method/records and source peer. Every original file was reread and every archive member was read back without extraction or execution. All five base64 parts decoded to the same full gzip.

The gzip is 205,923 bytes, SHA256 e907feadeed7c3572211dcd92bc9a3ef9a68c5e5720ec523c89dfb2abfcd4a29. Archive members use mode 0600; original file modes and complete identities are retained in custody/archive-manifest.json. The gzip content digest identifies archive bytes; the published base64 part blobs carry the archive.

Only ROOT publishes repository refs. This actual-data packet does not change production HIA sources, runtime tests or any stopped execution path.
