# Linux atomic64 derived helpers in HIA

The component adds `inc_return`, `dec_return`, `fetch_inc`, `fetch_dec`, `andnot` and `fetch_andnot` to the existing atomic64 core and conditional helpers. The [ABI](../compatibility/linux-atomic64-derived-v1-abi.json) partitions the 35 unsuffixed `raw_atomic64` functions in the pinned Linux fallback header into the existing 23 core functions, six conditional functions and these six additions.

## Implementation

The HIA source exports `f0` through `f5` and uses the existing qualified `hepta.hia.program.kernel-tlb.v1` compiler profile. Increment and decrement arithmetic wraps modulo 2^64. The fetch operations return the actual old value; `inc_return` and `dec_return` return the updated value. Both AND-NOT operations use all 64 bits of the complement mask, with the void operation adapted to a zero result.

The compare-and-exchange loops retry from the observed value after a failed update. Each call requires a live, owned, aligned eight-byte writable word in coherent RAM; concurrent users must preserve its lifetime. The component uses six locked CAS sites across its three loops. It introduces no imported function or alternate compiler lock.

The C reference retains twelve complete original Linux function bodies from commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`: six selected helpers and six dependencies. The reference transport includes the pinned x86 headers, rejects an unexpected architecture branch and uses eight actual pthread workers. Each thread increments its count only after the selected function has returned. A failed join ends the observer process before stack-owned thread state can expire.

## Verification status

The [source freeze](../validation/linux-atomic64-derived-source-v1-20261231/source-freeze.json) records all seven initial source identities. Source author byte comparison and Python AST checks passed. The [independent source review](../validation/linux-atomic64-derived-source-v1-20261231/independent-review.json) checked HIA return semantics, wrap arithmetic, retained original C bodies, selected preprocessor branches and thread lifetime handling. It also identified a missing retained-copy recheck in the builder; the published builder verifies both the original inputs and their retained copies at completion.

The finite plan contains 1,170 sequential cases and 20 cases with eight threads. It specifies 12,464 parallel returns per implementation. These are planned counts: this source checkpoint has zero HIA compiler invocations, zero C compilations, zero native calls and zero guest executions. The native comparison driver and its executed results are separate increments.

The builder preserves the original qualified compiler and raw images, compiles the same source twice with an empty PATH, requires identical object bytes, checks all six public exports and six locked CAS sites, and retains the linked library and executable text. It does not load or call the resulting library.

Full Linux acceptance remains `HOLD`. The 35-function partition is a bounded inventory of this pinned header; it does not establish all Linux atomic APIs, an LKMM proof, guest integration or full-kernel completion.

## First executed build

The [first build publication](../validation/linux-atomic64-derived-build-v1/publication-manifest.json) retains the complete actual build and all command streams. Two invocations of the original qualified kernel compiler, each with an empty PATH, produced the same 2,832-byte object (SHA-256 `1a318f28ff8a2b6dd08d7dafc05d473133b0c325f38c58d49ecee10fe882e7f3`). The object has six locked CAS sites and no undefined symbol. The linked library exports exactly `f0` through `f5`; its executable text is 2,047 bytes.

All seven build commands completed successfully. The archive preserves 31 regular files, including the original validator, lock, qualification report, compiler artifacts, source, stdin and raw streams. Original and retained inputs passed the final identity checks. This closes the component build step; native comparisons and guest integration remain pending. Actual counts are two HIA compilations, zero reference C compilations, zero native calls and zero guest executions.

## Native comparison entry

The [native source freeze](../validation/linux-atomic64-derived-native-v1/source-freeze.json) adds the consumer, standalone Make entry and two incorrect-source controls. Run `make -f tools/linux_atomic64_derived_v1.mk native-linux-atomic64-derived-v1` with `HIA_ATOMIC64_DERIVED_BUILD_REPORT`, `HIA_ATOMIC64_DERIVED_LIBRARY` and a fresh `HIA_ATOMIC64_DERIVED_NATIVE_OUTPUT`. This target consumes an existing qualified build without an implicit rebuild.

The consumer compiles the retained original Linux wrappers and records actual returns and complete memory pages. Its eight-thread cases check modular return ranges, per-thread order and the distinct-bit old-value chain. The data reader binds all six called functions to retained libraries, with complete sealed images and loaded read-execute text checked before and after execution. Missing worker terminal records leave return counts unknown.

The source check, Make dry run and six optimization refusals passed. The two incorrect sources change only the increment return from new to old, and the AND-NOT mask from complement to identity. Both require actual behavioral rejection; this source checkpoint contains no new C compilation or native call. Executed campaigns retain original failures and observed counts separately.
