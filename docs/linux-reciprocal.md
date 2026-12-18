# Linux basic reciprocal division in HIA

Status: two HIA compilations produced identical objects, and one GCC build plus one native fixture run passed. Complete linked code and metadata match the original object. Kernel and guest execution remain untested; full Linux acceptance remains HOLD.

This implements the basic Linux reciprocal pair: calculate a descriptor once for an invariant positive u32 divisor, then reuse multiplication and shifts for u32 dividends. It does not implement reciprocal_value_adv.

## API and scope

Source src/linux_reciprocal.hepta.in is Git 43aa0429f075ca68dba7953ecfd77115db1875a3. The existing hepta.hia.program.link-views.v1 profile exposes:

| Export | HIA signature | Contract |
| --- | --- | --- |
| native_linux_reciprocal_value_packed | (u32) -> u64 | Encode the basic descriptor for d in 1..4294967295 |
| native_linux_reciprocal_divide_packed | (u32,u64) -> u32 | floor(a/d) for any u32 a and that divisor's canonical descriptor |

Both declare trap effect 8. There are no memory operations, borrowed views, imports or calls. The constructor takes at most 32 iterations; the fast function has no loops or division. The source contains two functions, seven blocks and 44 typed operations.

The descriptor is an integer encoding: m in bits0..31, sh1 in bits32..39, sh2 in bits40..47, and zero in bits48..63. It is not the C struct representation, padding or return ABI. The C fixture packs the original fields explicitly.

A valid descriptor must equal the constructor result for the divisor whose quotient is requested. A general 48-bit word is not automatically valid. No result, refusal, trap or compatibility behavior is promised for d=0, noncanonical descriptors, nonzero reserved bits, invalid shifts or an incorrect divisor/descriptor association.

## Fixed source and recorded implementation gap

All upstream files are from gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:

| Original | Git blob |
| --- | --- |
| lib/math/reciprocal_div.c | 6cb4adbb81d27b497d91e538c46cf1359fdbb051 |
| include/linux/reciprocal_div.h | 585ce89c0f336d0d5ab6895be6ccf9fe1b0a1c02 |
| include/asm-generic/bitops/fls.h | 8eed3437edb95c1c4b2427efdec726e60847175f |
| include/asm-generic/div64.h | 25e7b4b58dcf55a395b9db72e01f2cd220da58a0 |

Whole files are retained as context. The usable reference preserves the exact basic descriptor struct, generic_fls, LP64 do_div macro, reciprocal_value and reciprocal_divide. It contains no advanced declarations or implementation. The source relation records complete definitions and UTF-8 byte offsets. Host integer types, attributes, fls alias and side-effect-free local min/max adapters are explicit.

At HeptaKernel cca9e7a5a005d7d2d9f05d59b0f037daf3250d51, complete nontruncated src/compatibility/tests/docs trees have 490/484/1407/805 entries and no reciprocal-named component. All29 current linux_*.hepta.in bodies were read completely with no reciprocal implementation. Entire coverage JSON c3a71158104df00fed8d72c12a414f1b05cc86ef was parsed and searched without a reciprocal or div64 remainder claim. This records the product gap before this component was added; it was not a search of every historical archive. Existing int_pow/GCD/sqrt/mul-add-div remain unchanged.

The existing public ABI admits one scalar result. Explicit integer fields carry the three-field descriptor without a new aggregate or pointer ABI. Only new files are added; no compiler, ordinary manifest, kernel dispatch, memory or guest path is changed.

## Constructor and widths

Let B=2^32, M=B-1, 1<=d<=M, l=ceil(log2(d))=fls(d-1), p=2^l, and m=floor(B*(p-d)/d)+1.

For d=1, l=0, p=1, m=1 and both shifts are zero. The packed value is1. There is no m=B truncation in this original branch; B+m appears only in the proof.

After k loop iterations, the HIA state is rest=floor((d-1)/2^k), count=k, power=2^k. Termination occurs at fls(d-1), so l<=32 and power<=B. The only constructor right shift is1.

For d>1, 2^(l-1)<d<=2^l. Therefore 0<=p-d<=2^31-1 and B*(p-d)<=2^63-B, which fits u64. Division uses positive d. For d=1 the numerator is zero.

Moreover 2d-p is a positive integer. Thus B*(p-d)/d=B-B*(2d-p)/d<B-1, since d<B. Floor and increment give 1<=m<B; the d=1 result also satisfies this. Packing uses disjoint fields with sh1=1 and sh2=l-1 in0..31 for l>0. All values fit u64 and the top16 bits remain zero.

## Fast-path proof

For 0<=a<B and 1<=m<B, a*m<B^2 fits u64. Let t=floor(a*m/B). Then 0<=t<=a, strictly t<a when a>0. Consequently a-t does not underflow, and t+((a-t)>>sh1)<=a<B. The source avoids a potentially overflowing u32 sum a+t.

For d=1 the zero shifts yield t+(a-t)=a.

For d>1 set K=B*2^l and m'=B+m=floor(K/d)+1. Define e=m'*d-K. Euclidean division gives 1<=e<=d, including e=d when d divides K. Since a<B and d<=2^l, we have a*e<K.

Now t+floor((a-t)/2)=floor((a+t)/2). The final shift therefore gives floor((a+t)/2^l)=floor(a*m'/K), using a+t=floor(a*m'/B) and composition of integer division by powers of two.

Write a=q*d+r, with 0<=r<d. Then a*m'/K=q+r/d+a*e/(K*d). The final term is nonnegative and strictly below1/d, so this expression is in[q,q+1). Its floor is q=floor(a/d). This proves the whole admitted domain.

K can equal2^64 at l=32. It is a mathematical proof quantity, evaluated by the C descriptor oracle in unsigned __int128. HIA never forms K: it forms the smaller bounded B*(p-d), so no u64 shift by64 is needed.

| d | l | m | sh1 | sh2 | Packed hex |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 0 | 1 | 0 | 0 | 0000000000000001 |
| 2 | 1 | 1 | 1 | 0 | 0000000100000001 |
| 3 | 2 | 1431655766 | 1 | 1 | 0000010155555556 |
| 2147483648 | 31 | 1 | 1 | 30 | 00001e0100000001 |
| 2147483649 | 32 | 4294967293 | 1 | 31 | 00001f01fffffffd |
| 4294967295 | 32 | 2 | 1 | 31 | 00001f0100000002 |

All fast right shifts are valid: constants32/40 act on u64, sh1 is0/1, and sh2 is0..31. The final cast to u32 loses no admitted result bits. Declared trap effects cover the checked operations without requiring a trap on a valid input.

## Finite independent reference fixture

The C fixture e4bac98b65d6498d89c965e3e24fdc514139238f calls the exact Linux basic functions from reference d4005f13fa943b89b18a1d009743d774e943fd62. GNU11 is required for the original do_div statement expression. LP64 and integer widths are asserted.

For each divisor, it compares the HIA descriptor against explicit original-struct packing and an independent unsigned-128 oracle using K/d+1-B. It then reuses that actual HIA descriptor for its dividend group. Every fast result is compared to the full original reciprocal_divide body and direct a/d, and checked against q*d<=a<(q+1)*d.

Even an incorrect u32 candidate q cannot overflow these u64 interval products: (q+1)*d<=2^32*(2^32-1)<2^64. Original C product multiplication is widened before multiplying. Shift counts, generated inputs, conditional boundaries and PRNG operations are defined; no zero divisor or invalid descriptor is deliberately called.

| Group | Constructors | Fast divisions |
| --- | ---: | ---: |
| d=1..255, a=0..255 | 255 | 65,280 |
| Neighbors of all32 powers of two, 16 boundary dividends | 95 | 1,520 |
| d=1..4095, six divisor/quotient-edge dividends | 4,095 | 24,570 |
| 4096 deterministic wide divisors, eight random dividends each | 4,096 | 32,768 |
| 4096 divisors descending from U32_MAX, four edges each | 4,096 | 16,384 |
| All32 powers of two, a=0..4095 | 32 | 131,072 |
| Total | 12,669 | 271,594 |

Observed HIA returns total 284,263: 12,669 constructors and 271,594 fast divisions. The same counts apply to the two original Linux references and two independent oracle classes. All 543,188 interval assertions passed. The xorshift32 seed is6d2b79f5, shifts13/17/5, with final state42c37578. Ordered inputs and results yield fingerprint20d05087fc26698a.

The authored BigInt method979598da2c8e97d1260872a33aab0c16edef2a23 checks each field formula, arithmetic bound, reciprocal result and direct quotient. It completed as pure data in490ms. This is not an HIA interpreter or C execution. Seven wrong arithmetic-result controls remain distinct from the direct oracle; no mutated subject is run.

The observed native stdout matched all 435 bytes of the frozen expected JSON line, including the final LF: Git117a7cd5caa6f1babff86c662bdbccd1238eb0bd, SHA256 cd9196de8c24fa28938349f7d3ca2bae1c92e682bfc5cc787b3a9849119dee34. The original authored expected text remains unchanged. The actual report and original execution receipt below establish the observed NATIVE_NUMERIC_PASS result.

The initial authored count assertion miscomputed255*256 as255*255. Its failure2eaa4b204682bd19469473ee607464deb487e0cc and initial method97eb61dce3d59e93fc85e6a8df70e6f7eba606ff are retained. Exactly two count constants changed; source and arithmetic formulas did not. The corrected result is a8b49c65a993f8da9ae9a4479b198a7807b19f0e.

## Observed compilation and native qualification

Expected metadata is672 bytes, two HIALVW01 records: [u32]->u64 and [u32,u64]->u32, effect8, contract1, no imports/call sites. Export symbol indices are2 and3: the canonical ELF layout begins with null symbol0 and local .text symbol1. Its raw identity is722a5c11e5349435c7ec5cb13b1cb900622f8da4.

The initial source package predicted export indices3/4 incorrectly. ROOT caught this before publication or candidate execution. Only the two metadata symbol-index fields and their identities were corrected; HIA, C fixture, reference and arithmetic results remain unchanged. The original READY, ABI, metadata and documentation are retained under validation/linux-reciprocal-source-8180/history/, with the precise delta in metadata-prediction-correction.json.

ROOT performed the unique two-compilation request once (original terminal 4aa1ba, exit 0). Both original compiler stdout files contain the same complete 3,320-byte object, and both stderr files are empty. The saved canonical reader checked the entire object layout and every predicted metadata byte.

ROOT then performed the separately reviewed single GCC build and single native invocation (original terminal b12503, exit 0). Each command exited 0 with empty stderr. All three original ownership cleanups reported closed with empty signal and reap lists. The fixture returned all 284,263 results and the expected fingerprint20d05087fc26698a. No compiler or native command was replayed during saved-byte review or archival.

| Observed artifact | Bytes | Git blob |
| --- | ---: | --- |
| Original HIA object | 3,320 | cc141ae072cc46a4cc88fa4b33abed5ab6a738db |
| Whole HIA text | 1,822 | 3b1f2a6e37831c1c145c093e49ba4cb8a6727bd0 |
| Complete metadata | 672 | 722a5c11e5349435c7ec5cb13b1cb900622f8da4 |
| Native executable | 21,712 | 0189df90468aee59d5b3fd7fe20c9d343666f50e |
| Original native report | 7,077 | 38fa85d019ee6908bbaa507a0a8d343cf5cbf362 |
| Original native execution receipt | 7,338 | 9ece30566c221c191f1f0dc9a2ac2e1b3568f83e |
| Whole linked-byte review | 1,084 | 8a9120467c05f13ce105c49a8ceff31978851b25 |
| Post-input preservation report | 61,780 | 0ef8d333f2dce9fc56c0485005a62888656922db |

The frozen saved-byte checker compared all 1,822 HIA text bytes and all 672 metadata bytes in the native executable. The constructor export remains at object offset1,708 with size51; the divide export remains at offset1,759 with size63. Both share one complete object placement, with no external object relocations and a nonexecutable native stack.

All 137 admitted input files, including the six host tools and two selected helpers, were rechecked byte-for-byte with their permissions after the native run. The complete native task contains 21 files and 25 archive members. Its 44,516-byte XZ archive has Git d9b5eced95aa257a14700c3a8edc4e5363a6b4ed; every archived file byte and permission was compared to the retained original. The earlier complete compile archive and qualification copies are referenced and checked, without duplicating them in this native archive. See [the actual evidence READY](../validation/linux-reciprocal-native-8180/actual/READY.json).

The original shared workspace disappeared after the real compile and its first postcheck. ROOT restored the exact 49 qualification files into a new directory, and the native preflight and postcheck verified those copies against the unchanged original manifest. This establishes byte identity in the new scene; it does not restore continuity of the missing old scene. The original authored count failure, metadata prediction correction, and data-only TAR permission-comparison failure remain preserved.

The API and admitted domain above are unchanged. The finite fixture and source proof support the basic positive-divisor packed interface. They do not establish kernel integration, guest behavior, arbitrary descriptors, the C struct ABI, advanced reciprocal operations, a hermetic host SDK, or full Linux acceptance.
