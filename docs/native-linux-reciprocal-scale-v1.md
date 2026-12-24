# Linux reciprocal_scale: independent scalar source candidate

## Current status

This is an unexecuted source candidate. No candidate author, reference model, HIA text interpreter, source test, compiler, decoder, native loader, host call or guest has been run for this component. The intended source suite contains 20 methods. Its future preparation must measure all file bytes, modes and the complete five-module import closure before the source request is considered for execution.

The fixed repository baseline inspected for this work is HeptaKernel commit f4113c532949b4673af53295927d7eaf39285ca5. No reciprocal implementation or reciprocal qualification checkpoint was found in the inspected source, tools, tests, compatibility and documentation inventories. This candidate adds one leaf; it does not complete the lib/math or include/linux families.

## Exact Linux definition and scope

The definition is the complete reciprocal_scale function in include/linux/math.h at torvalds/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The complete 6,091-byte header is retained as source data with Git blob 1e8fb3efbc8ce9099e11f43db6ff3088f1570e46. The source lock also binds eight complete Linux type/header evidence files. These nine files are an explicit semantic selection, not a recursive C include or Kconfig closure.

The original function takes two u32 values, val and ep_ro, widens val to u64 before multiplying and returns the product's high 32 bits as u32. Both inputs include zero. A zero endpoint returns zero; there is no division and no nonzero precondition in the original expression. For a positive endpoint, the result is in [0, endpoint). The maximum normalized product is 18,446,744,065,119,617,025, below 2^64; the maximum result is 4,294,967,294.

The related reciprocal_divide, reciprocal_value and reciprocal_value_adv functions remain outside this leaf. The pinned tree places the builder implementation at lib/math/reciprocal_div.c. Its existence does not qualify those functions here.

## Public carrier and HIA

The sole export is native_linux_reciprocal_scale_v1(left:u64,right:u64) -> u64. left corresponds to val and right to ep_ro. Each raw u64 carrier is independently normalized to its low 32 bits before multiplication. Every raw u64 pair is in scope. The result is zero-extended unsigned data, not errno or a Boolean.

The HIA has one function, one block, seven instructions and eight function-wide SSA names. It uses the existing bit.and and int.mul.wrap operations, followed by int.shr.checked with constant 32. The normalized multiplication cannot overflow u64, so the existing wrapping operation is exact for this leaf. The checked shift retains effect mask 8. There are no imports, buffers, loads, stores, allocations, mutable state or external calls.

The declared ABI has parameter codes [1,1], result code 1 and effect mask 8. The future compiler metadata expectation is one 320-byte record plus a 32-byte header, totaling 352 bytes, with zero relocations. These are declared expectations; no object, symbol offsets, metadata or executable bytes have yet been produced for this candidate.

## Independent reference and planned inputs

The reference validates exact Python int raw carriers in [0,2^64-1], rejecting bool, float and subclasses. It reduces each value modulo 2^32 and decomposes both normalized values into high and low 16-bit limbs. Four partial products and explicit base-65,536 carries produce the high word. The oracle does not multiply the complete normalized operands or right-shift their product. Separate test inequalities use unbounded integer products.

The planned corpus retains all 8,097 labeled raw pairs, including duplicates:

| Group | Planned rows | Scope |
| --- | ---: | --- |
| Boundary pairs | 256 | Sixteen values in each position |
| High-six-bit Cartesian grid | 4,096 | Every pair in 0..63, scaled by 2^26 |
| Power neighbors | 480 | Thirty-two powers, three neighbors and five endpoints |
| Threshold neighbors | 193 | Selected quotient boundaries and immediate neighbors |
| Raw u64 pairs | 2,048 | Two deterministic sequences, with 512 pairs of each parity combination |
| Paired high-word aliases | 1,024 | Sixty-four low-word pairs with all sixteen selected upper-word combinations |

Sixty-four fixed literal facts are stored as data. Every fact was independently calculated with exact BigInt arithmetic while preparing this candidate; these calculations are not HIA or source-suite execution.

The property suite also plans a complete selected 8^4 halfword-carry grid, threshold inequalities, monotonicity, symmetry, single-step increments, result byte encoding, explicit zero endpoints and raw-alias pairing. This finite corpus is not an exhaustive u32-by-u32 or u64-by-u64 test.

## Text interpreter and meaningful refusals

The typed interpreter derives from the complete GCD interpreter blob c8204f198621ed2c92356ee8cec2d2de204edd76. Four explicit edits change only the module description, export/block constants, fuel/block bounds and an exact block-layout diagnostic. The complete Interpreter class and parameter/argument readers are byte-identical to that parent. The source-only context records both original raw arguments, every instruction count, checked shift and optional block state.

The planned suite keeps 25 individually distinguishable numeric HIA mutants. It separately checks 32 parser refusals, four admitted fuel refusals and two admitted checked-shift refusals. The canonical function costs seven instructions; a six-instruction budget must raise before return. All attempt/return/raise records and the original counters are retained. The planned admitted calls-minus-returns difference is six, never normalized to zero. A future actual report must derive its counts from the complete recorded streams.

The suite preserves six original observation lists as JSONL: corpus, goldens, properties, mutants, parser-refusals and call-events. No sampling, truncation or regenerated replacement observations are part of the planned collection.

## Complete source boundary and lineage

The exact planned source inventory has 26 files: 13 existing immutable source-data files, four new immutable fixtures and nine new component files. The author has 17 data pins, including nine Linux files, three existing compiler source fixtures, one existing Disjoint toolchain lock and four new fixtures. The five project Python modules are the author, independent reference, corpus, text interpreter and source controls.

The author, ABI, lock, HIA, reference, cases and controls are derived through complete explicit parent-to-candidate text transformations. The author retains its six full I/O/render/entry helpers. The controls keep complete stream writing, original counters, failure reporting and source-before/source-after snapshots. Historical parent qualification remains historical; it is not transferred to this new tuple.

All new source paths are independent. The live shared registry, launcher, Make rules, workflow, compiler, native observer, default runtime and guest paths are unchanged. A separate ordinary native proposal would require its own reviewed source closure and sequential build, host and saved-evidence stages after actual source qualification.
