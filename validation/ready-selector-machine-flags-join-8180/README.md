# Fixed machine-path / flags-origin evidence join

This packet records one new, data-only cross-check of the saved f38/f39 machine-block relation and the independently saved flags-origin analysis. The first invocation exited 0 (original terminal `8722e0`), its stderr is empty, and all fixed inputs and the method were read back in full. It does not rerun either analysis, the decoder, a compiler, any native target, or a guest.

## Result

The result is `FIXED_MACHINE_PATHS_AND_FLAGS_ORIGINS_CONSISTENT`. Complete control-flow comparison gives **339 distinct edges = 331 intraprocedural normal edges + 1 callee edge + 7 RET/UD2 terminal edges**. Every endpoint is compared, and every complete edge is independently witnessed by the saved paths. The caller's normal CALL continuation remains one of the 331 normal edges; the callee entry is the separate additional edge.

The input machine report contains two prologues and 23 block paths. Their 481 instruction occurrences cover all 328 unique instructions in the fixed 1,998-byte interval. Each recorded instruction's offset, end offset, normalized operation and function agree with the flags report. The complete raw instruction concatenation also reproduces the common fragment identity.

All **19 conditional consumer instructions, 20 distinct site/flag obligations, and 42 path occurrences of flag reads** were checked. For every occurrence the method requires an earlier local writer in that saved trace, compares the exact symbolic value recorded by the read with the last writer's value, and then joins that writer with the exact independent reaching-origin event and incoming consumer state. Every relevant event is a defined CMP or TEST origin. No occurrence is accepted by count alone.

The result retains all 20 obligations and all 42 individual occurrence locations, together with each complete trace's identity and the full edge list. The two components use different representations: the machine report saves symbolic CF/ZF expressions, while the flags report saves may-sets of definition or undefined-origin events. This join checks consistency between those saved representations. It does not prove the truth of the symbolic arithmetic expressions again.

## CALL, shift and path handling

The method starts every prologue or block-path trace with unknown CF and ZF. It therefore does not silently assume that an incoming block flag has a usable value. All observed consumers have a local modeled writer before the read.

At the opaque callee boundary it clears both tracked flags, regardless of the CALL instruction's own intrinsic flag behavior. After each saved shift it also clears both flags. This is a conservative loss of information, not a claim that a zero-count shift physically changes flags. The upstream flags analysis separately retains the count-zero, count-one and larger-count alternatives. There are three unique shift sites and one opaque call site. Any later consumer would need a new modeled writer.

All saved syntactic paths, including paths ending in UD2, participate in this cross-check. The method does not solve path predicates or import the other report's trap-unreachability argument to discard a flags obligation.

## Complete activation memory

The activation comparison requires the complete component partition and exact coordinate system:

| Activation | Half-open byte span | Incoming return slot |
| --- | --- | --- |
| f38 and nested f39, relative to f38 RBP | [-2192, 16) | [8, 16) |
| Standalone f39, relative to f39 RBP | [-800, 16) | [8, 16) |

The parent frame is 1,376 bytes; the child frame is 800 bytes. The nested CALL return cell is [-1384,-1376), the nested saved parent BP is [-1392,-1384), and the child locals occupy [-2192,-1392). The saved component partitions cover the two stated spans without gaps or overlaps.

All 295 saved frame-access occurrences lie within the applicable complete span. Four saved RET instructions explicitly read their incoming [8,16) control cell and do not write it. The join keeps that read-only slot in the activation contract even though it is absent from the may-write footprint. It also checks the saved parent scratch argument [-1376,-1368) and nested result [-864,-856).

These are checks on saved symbolic memory records. External argument/result disjointness, including physical aliases through other mappings, is still a precondition. The method does not observe concrete memory permissions, lifetime, ownership, CET state or runtime isolation.

## Exact current provenance

The machine side is the revised-contract result and its matching source, wrapper and original successful attempt:

- Result: `3936f807a7b4217057fb47cd8006eef3a29215f6`, 1,449,511 bytes.
- Source: `d97d78b9836e50188774209b9b6ef3957c18847e`, 51,446 bytes.
- Wrapper: `0817112bbe58f414c63e306022aaa8bb86254ea9`, 7,871 bytes.
- Saved execution record: `cf9fac7904fca5dc6b6f699a2ff9001b709271a6`; its third attempt records original terminal `16cc19`, exit 0, and the complete stdout/result identities.
- Flags report: `57e24f8a2072752974eb5a3c61941baa2e52a24c`, 719,163 bytes; its saved execution record binds terminal `12467b`, exit 0.

The two reports bind the same full HIA module `d4de068775008199b30699cd89f756220d5b8f6a`, actual object `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`, decoder result `fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a`, and the complete 1,998-byte fragment. The superseded machine proof version is not substituted.

Nine fixed inputs total 2,243,239 bytes. Every input is bound by complete byte count, SHA-256 and Git blob identity before parsing and by a complete postread. JSON duplicate keys and nonfinite numbers are rejected; integer tokens use exact Python integers. The ten floating-point tokens in saved execution timing metadata are preserved as decimal text and are not used for semantic comparisons.

The machine and flags original terminals are verified from fixed saved execution records. This new checker does not independently contact the execution service or create a replacement terminal. The complete prior input payloads remain at the paths in `input-manifest.json`; this compact packet references them rather than duplicating their large archives.

## New invocation and retained artifacts

The actual new method was run once as:

```text
python3 -I -S -B /tmp/heptakernel-8180-machine-flags-join-k-01/join_machine_flags_saved_results.py
```

Its stdout and stderr were captured into fresh sibling files, using shell noclobber. The method requires its nine fixed data files under its own `inputs/` directory, creates a fresh `data-01/` directory, and refuses to overwrite an earlier result. It imports only Python standard-library modules and never imports or executes any input source. Both the machine source and wrapper are treated as opaque pinned data.

The packet preserves the whole new method, input manifest, actual result, stdout, stderr, original invocation and terminal, the AST/input reader, and the post-execution data reader. Full original outputs were hashed independently in V8 and read back from immutable Git blobs.

The original machine report's complete normal-access, code-bias, nonaliasing, CET-disabled and no-asynchronous-interference premises are retained verbatim in the result. A matching evidence chain supports those conditional claims. It does not establish whole-caller CAS or IRQ behavior, scheduler or kernel runtime qualification, general compiler correctness, or completion of a full Linux rewrite.
