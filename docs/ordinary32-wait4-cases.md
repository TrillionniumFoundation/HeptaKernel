# Ordinary32 wait4 case data

Status: **SOURCE CASE DATA ONLY; RUNTIME UNQUALIFIED**.

`tools/ordinary32_wait4_cases.py` provides finite, complete before/expected data for a future invocation of the wait4 candidate inside the actual ordinary32 provider composition. It adds a separate wait4 sequence without changing the frozen `tools/ordinary32_preserved_cases.py` emitter or its comparator. No Python case generator, C reference, native fixture, gate, image or guest was executed while preparing this package.

The source projects the original 6,056 C fixture descriptors, adds eight combined outer-admission cases, and can interleave wait4 data around explicitly supplied original ordinary-model cases. It does not establish equivalence to executing the C fixture. Live pointers, full physical allocations, image provenance, provider closure and runtime policy remain obligations of a separately reviewed owner.

## Public interface

The module imports only Python standard-library modules. Import creates constants and function declarations; it does not read project sources, generate cases, import a project model, write a file, compile, load or invoke native code. There is no command-line entry point.

| Function | Result and scope |
| --- | --- |
| `verify_sources(repo)` | Reads all seven fixed source files, 274,586 bytes total, checking size, mode 0644, SHA-256, Git blob identity, regular single-link custody, complete EOF and stable metadata. Returns `SOURCE_IDENTITIES_VERIFIED_DATA_ONLY`. |
| `iter_fixture_projection(assumptions=..., user_address=...)` | Yields the original 6,056 descriptor projections as complete logical-root cases. |
| `iter_outer_precedence(assumptions=..., user_address=...)` | Yields eight new combinations with indices 6056 through 6063. |
| `ordinary_anchor_manifest(anchors)` | Identifies complete original before/expected anchor roots. Its status explicitly leaves anchor provenance unqualified. |
| `iter_ordinary_interleavings(anchors, assumptions=..., user_address=...)` | Yields wait4, the preserved ordinary transition, then wait4 for each anchor. Starts at index 6064. |
| `iter_wait4_cases(assumptions=..., user_address=..., ordinary_anchors=())` | Yields the three groups in one finite ordered sequence. |
| `plan_metadata(ordinary_anchor_count=0)` | Returns counts, budgets, fixed inputs, model assumptions and remaining qualification obligations. Counts describe a plan, not observed generated cases. |

The exact six fields of each case are `index`, `label`, `lengths`, `before`, `expected_status`, and `expected`. Both root tuples contain immutable raw-frame 160-byte, user 4,096-byte and context 13,712-byte values. Logical lengths are separate so malformed-shape cases still retain complete physical root data.

The existing `compare_one_case(case, transport)` interface accepts these fields unchanged. Its transport must report complete initial/observed allocations and the full 64-bit return register. It checks every retained prefix, root and suffix byte. The case module never calls that comparator or a transport itself. A future owner must pin this module's complete source in addition to calling `verify_sources`; that helper does not verify its own source or authorize code loading.

## Finite case plan

| Group | Cases | Preserved or added relationship |
| --- | ---: | --- |
| Original PID/options/carrier matrix | 5,680 | Ten PID bit patterns × 142 options × four high-word carriers, in C order |
| Original deterministic integer sequence | 256 | Same 64-bit LCG, argument normalization and ordering |
| Original expected-state reuse sequence | 64 | Same argument schedule; later before roots use the preceding immutable expected roots |
| Original identities | 28 | Seven identity numbers × four carriers |
| Original shape refusals | 6 | Each root length one below and one above its exact size |
| Original stopped refusals | 12 | Each of the four process words set to 1, 2 or all ones |
| Original capture refusals | 10 | Segment, address, flags and RCX/R11 binding defects |
| New outer-precedence combinations | 8 | Shape, stopped, segment, address, flags and binding errors ahead of illegal wait options and INT_MIN |
| Ordinary interleavings | 3 per supplied anchor | Wait4 before, original ordinary transition, wait4 after |

With no anchors, the plan contains 6,064 cases and 217,915,904 bytes across all before/expected roots. The two original ordinary-sequence variants yield 50 potential anchors, hence 6,214 cases and 223,306,304 root bytes when all 50 are independently supplied and bound. The hard cap is 64 anchors, 6,256 cases and 224,815,616 aggregate root bytes.

Generation is incremental and writes no stream or file. These aggregate byte counts are not a request to retain every case. A future owner must enforce wall-clock, resource and output budgets and preserve first-failure evidence. The previous CI's 8 MiB output and 128 MiB total limits do not automatically cover this data plan.

The independent JavaScript descriptor checks observed the exact 6,000-wait partition: 107 ECHILD, 3,256 EINVAL, 264 ESRCH and 2,373 subset ENOSYS. The expected empty-reference branch count is 2,480. Terminal LCG state is `f30e6e4d07fa262f`; ordered descriptor/result fingerprint is `2765538c4cecdad3`. Those are integer descriptor observations, not Python-generated roots or native results.

## Wait semantics and outer priority

The 142-option corpus contains all 64 combinations of the six permitted Linux option bits and each of the remaining 26 low-word bits with bases zero, WNOHANG and the full legal mask. Four high-word carriers exercise low-32-bit interpretation of syscall number, PID and options. The PID corpus includes INT_MIN, INT_MIN + 1, negative process-group forms, -1, zero and positive extremes.

The independent integer contract follows the pinned C front end with an explicitly empty `do_wait` model: invalid option bits yield EINVAL before INT_MIN yields ESRCH; all other reference outcomes are ECHILD. The finite HIA subset preserves those first two errors and permits ECHILD only for options zero or WNOHANG with PID -1 or a positive PID. Other otherwise legal combinations yield ENOSYS for the unsupported subset. This is not a general Linux process model.

The outer bridge's ordering is preserved: root shape first, then active-process record, then adapter reset and capture validation. Segment checks precede user-address geometry, flags, and RCX/R11 binding. Only admitted captures reach low-32-bit syscall dispatch. The eight added cases combine later errors deliberately so the expected outer control result cannot be mistaken for a wait errno.

The required declarations are single BSP, PID/TID 1, parent PID 0, incarnation/epoch 1, no children, adoption, ptrace children, task switching, process creation or threads, and exclusive roots with no nested entry or concurrent owner. Exact dictionary/type validation checks only the caller's model declaration. Zero process words and a source policy receipt do not independently prove an executing kernel satisfies this policy.

## Complete-root expectations and copyout

For admitted wait4 data, only the raw RAX word and these context ranges may change:

| Context range | Bytes | Purpose |
| --- | ---: | --- |
| Offset 320 | 544 | Complete zero-first wait staging, ledger and plan scratch |
| Offset 13,536 | 128 | All 16 saved register words |
| Offset 13,664 | 16 | Control publication and full syscall result |

The namespace, packet, remaining arena, VFS state and four process words are compared unchanged. Every user byte remains unchanged, including potential status and rusage regions. Identity calls leave all scratch and VFS bytes unchanged. Shape and stopped refusals leave all roots unchanged. Capture refusals preserve raw/user and every context byte except the cleared 16-byte adapter.

Status carriers use null, user + 32 or user + 4092; rusage carriers use null, user + 256 or user + 3952. The latter offsets accommodate the C fixture's four-byte status and 144-byte rusage at the end of the user root. The supplied user address is validated only as an aligned, bounded integer. It must equal the actual live payload address of the owned user allocation. The unchanged comparator's return format has no address field, so a future owner must retain a separate address/allocation binding receipt; otherwise a no-copyout result alone would not prove those nonnull pointers were live.

## Ordinary-provider isolation

Anchors must be complete, admitted, original ordinary cases with one of the original routed low-word numbers 0, 2, 3, 8, 17, 32 or the frozen sequence's unsupported 9999. The checks retain original namespace/process bytes, capture publication and complete expected roots. They reject arbitrary shapes and capture defects. They do not establish an anchor's model provenance: the frozen emitter, binder and stream receipts remain required.

The middle ordinary case keeps `anchor["expected"]` unchanged. Its before state uses the preceding wait4 expected user/context. The fixed stage-in provider copies all 4,096 user bytes into the 4,192-byte arena beginning at offset 320, covering the entire 544-byte wait scratch. Capture and publication overwrite their full 128/16-byte ranges. Thus the extra wait scratch is erased before the original ordinary transition; the final 96 arena bytes stay governed by the original anchor.

This is a source-conditioned data relationship. The generator does not call a VFS model or real provider, and rolling expected bytes do not prove the same physical allocations were reused. A future owner must separately bind each transition, image and allocation sequence, then compare the full roots after each actual call.

## Source lineage and retained differences

The source pins preserve the original HIA candidate, C fixture, C reference, ABI, staging provider, source policy receipt and frozen comparator. Their complete identities are in this packet's inputs and API records.

The original C `kernel_wait4` function was compared with complete [Linux kernel/exit.c at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c). The only function-text difference is the header's added `static ` prefix. The retained relation records whole-file and whole-function identities. This comparison did not compile or invoke the header, and the new Python calculation implements the stated integer contract independently.

Full C-fixture execution equivalence remains unclaimed for concrete reasons:

- The original C fixture allocates 16-byte guards plus one spare byte, whereas the frozen comparator requires at least 32-byte prefix and suffix guards. This module projects logical roots only. It does not claim the C fixture's 109,413,752-byte physical-allocation comparison total.
- C pointer carriers refer to C-owned live payloads. Python case data needs a separately established live user-address binding.
- The integer oracle is not an execution of the original C `kernel_wait4` front end or an actual Linux wait syscall.
- The C fixture's four external imports are fail-if-reached sentinels. A future ordinary32 image must use the 31 original real providers plus the actual wait4 candidate at index 26.
- Expected-state reuse and interleavings are data until an owner proves actual image/allocation continuity and compares each call.

The frozen preparer still binds original run 50417046306, job 155557621401, head d6040c3b120ec63726b37013d61cde9e4aae1964. Parent custody has reported that run's zero-subject GCC preflight failure. This packet does not change that pin, ingest a replacement result, or admit any actual object. A replacement campaign requires independently fixed provenance and the retained original failure lineage.

## What was actually checked

The author observed 48 JavaScript source/aggregate relationships and 6,000 low-word descriptor comparisons, plus the complete Linux/reference function-text relation. All source bytes used by those checks were read and identity checked. The retained JavaScript method records its own source identity and the full check results.

Actual Python execution, Python full-root case generation, C compilation, C reference calls, fixture runs, gate loads, native calls and guest boots are all zero for this package. The selected candidate functions and original staging source were read for the stated ordering and byte-range relationships; this does not assert a new full semantic review of all HIA functions or all transitive dependencies of the old source-policy receipt.

Before runtime qualification, remaining work includes the actual candidate receipt and exact 32-object/68-record/42-call graph, original gate/profile admission, whole loaded text and address binding, finite single worker ownership, policy proof, original model-anchor provenance, complete physical allocation comparisons and terminal success/failure evidence. The separate default90 image, full stack/return/transport coverage, general child creation, reaping, signaling, wakeup, threads and ptrace semantics remain open. No default runtime is adopted and full Linux acceptance remains HOLD.
