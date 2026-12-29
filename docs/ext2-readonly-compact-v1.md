# Compact ordinary ext2 readonly entry, version 1

This is a separately named source candidate for the ordinary, caller-buffer ext2 readonly parser. It does not replace the frozen runtime 101, 102 or current103 parser binding. The public six-word ABI and all ext2 stat/pread semantics remain those of compatibility/ext2-readonly-abi.json.

## Source transformation

tools/author_ext2_readonly_compact_v1.py pins the complete original 57,666-byte source and original ABI. It divides only f0 into three phase helpers. ec_preflight completes the original request extent, request shape, operation, pathname and filesystem checks before returning. The compact f0 then calls resolve and inode_get in their original order. ec_stat performs the original metadata reads and six output stores; ec_read keeps directory refusal, range calculation, mapping preflight and copying in their original order.

The original 18 helpers and their complete source suffix are unchanged. The author checks the new scaffolding and reconstructs all 21 original public blocks, then requires the complete recovered source to equal the original bytes. The original successful super_validate result is consumed only as a success/error predicate; the new preflight returns zero on that same successful branch. Returned errors preserve their exact original values and precedence.

No new buffer stores, privileged imports or physical addresses are introduced. Image/request mappings must remain resident and immutable for the synchronous call, and output must remain disjoint, as required by the original ABI. The compiler does not authenticate external mapping ownership.

## Ordinary qualification

tests/test_ext2_readonly_compact_v1.py uses the original native_build function code twice with independent globals; SOURCE is the only builder binding changed for the candidate. Both programs are compiled twice by the original qualified link-views compiler with empty PATH. Original undefined-symbol, deterministic-object and linked-text checks remain in force. Public ABI metadata must be identical.

Before native owner calls, both complete ordinary helper graphs pass the existing stack decoder and Analyzer with the unchanged 65,536-byte reservation and 3 × peak + 4,096 policy. This standalone graph measurement does not establish the full boot path.

The original four fixture shapes, complete ordinary/malformed/LARGE_FILE campaigns and seven protected-buffer cases run for both implementations. Ordinary pairs retain complete before/after image, request and output roots, including actual canaries, and actual return values. Exact original/candidate equality is required even where the original oracle accepts any negative errno. The original independent fixture oracle still checks each candidate result.

Protected cases reuse the original guard_child function code with an observing bind wrapper. That wrapper records the complete mapped prefixes and roots around the native call; the original read-only-input and inaccessible-suffix allocation and checks remain unchanged. The two implementations' exact protected-case returns and visible bytes are compared.

Raw roots are retained as content-addressed files. Identical roots may refer to one stored file, while the per-call records distinguish original and candidate observations. Source snapshots, compiler/link commands, objects, shared libraries, stack proofs, generated files and oracle observations remain bound to the report.

## Public commands

Choose new output directories. Supply the existing qualified link-views profile, not another view profile:

~~~sh
make -f tools/ext2_readonly_compact_v1.mk test-ext2-readonly-compact-v1 \
  EXT2_COMPACT_COMPILER=/path/to/qualified/profiles/views \
  EXT2_COMPACT_OUTPUT=/path/to/new/native-run
~~~

The saved replay verifies all recorded artifacts and reruns the unchanged ordinary corpus oracle over the saved full roots and returns. It also reruns the two original static stack analyses. It makes zero compiler, native-owner or guest calls:

~~~sh
make -f tools/ext2_readonly_compact_v1.mk verify-ext2-readonly-compact-v1 \
  EXT2_COMPACT_SAVED_REPORT=/path/to/native-run/report.json \
  EXT2_COMPACT_REPLAY_OUTPUT=/path/to/new/replay
~~~

## Remaining boundary

A separately identified full linked static candidate must replace only the original ext2 parser object, retain every other provider byte, and recompute the complete original boot stack before claiming any runtime stack improvement. No standalone number substitutes for that proof. Guest qualification, default runtime adoption, device I/O, filesystem writes, credentials, SMP ownership and full Linux acceptance are not established here. Full Linux remains HOLD.
