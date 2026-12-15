# Strict BSS metadata validator: source-only checkpoint

The new validator is authored and text-reviewed, **not executed**. It is tied to TLS source candidate `0d1042ee0df6d878d91735b8bb2dafa11617912f` and the unchanged 61-case metadata design. No Python AST parse, helper call, HIA/native compilation, native subject, guest, or workflow was run for this checkpoint. The author performed this text re-review; root supplies the independent review before execution.

## Exact execution boundary

`tools/validate_tls_owner_bss_zero_metadata.py` reads three complete pinned inputs:

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| Owner syscall observer | 52,904 | `05054da80bf0e1e13cabafb6d2a3e288324ebfed185a44b7fad85f5b18da0cdb` |
| Original pure-dependency source | 33,277 | `5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895` |
| Original metadata cases | 30,347 | `48a5281cf6e0a7b196ccdf2874b915981f8d18b4317cc0181b41a6f2f4ef9e28` |

The complete source hashes and Git blob IDs are checked before any extraction. AST parsing selects only the original `ProofError`, `require`, and `bss_initial_zero` definitions. Each exact definition is checked independently, including the original helper's complete 3,922-byte source slice. The selected AST has a restricted node/call/attribute inventory and a closed builtin namespace.

The script deliberately uses Python's builtin `compile` and `exec` once to materialize those three pinned definitions. It imports no original repository module or its top-level code. This is Python AST materialization, not an external, HIA, or native compiler invocation. There is no ELF parser, native loader, subprocess, hardware access, or source-code instrumentation.

## Case outcomes and failure evidence

All 61 case names, expected results, explanatory reasons, and exact first refusal messages are pinned. Fifteen cases expect the actual singleton `True`; forty-six expect the exact extracted `ProofError` with a specific message. A different exception, a different first guard, or a returned `False` fails the case.

Every case receives fresh ordinary dictionaries/lists and JSON scalars. Exact decimal wrappers become Python arbitrary-precision integers; ordinary strings, booleans and fractional values retain their types. The script stores complete input metadata before a call. It stores the actual return or full exception and complete after metadata before checking expected results. Every root must remain byte-for-byte unchanged under canonical JSON serialization.

Unexpected case failures are retained and the remaining cases continue when output storage remains writable. Interruptions propagate with a FAIL report. Attempted and completed predicate counts are separate; a persisted pre-call attempt does not prove entry after an abrupt termination. The original authored JSON remains unchanged and continues to say that its authored outcomes are not observations.

A final metadata PASS requires all 61 completed calls, all 61 reason checks, actual counts of 15 accepted and 46 refused, complete source and artifact reread, and replay of all 183 journal events without another predicate call. Root must also require process exit zero. Partial files or prior component successes cannot substitute.

## Proposed root-run command

Run only after root reviews this exact source and binds the three input files. The output directory must be new so prior results remain untouched.

```sh
python3 -I -S -B tools/validate_tls_owner_bss_zero_metadata.py \
  --source tools/check_disk_init_tls_owner_syscall_stack.py \
  --dependency-source tools/check_hia_kernel_tls_stack.py \
  --cases validation/tls-owner-bss-zero-source-repair/metadata-cases.json \
  --output build/tls-owner-bss-zero-metadata
```

The result directory contains the exact input snapshots, extracted definitions, extraction identities, expected contract, complete per-case results, actual journal, output inventory, and final or partial report.

## Qualification limits

The complete helper checks synthetic parsed-metadata records. These tests do not observe bytes in an actual BSS, a real loader, live memory, or hardware permissions. They do not parse either full ELF or qualify the 103-object image, the native gate, callback binding, or any of the four whole-image stack bounds. They preserve all three prior TLS static failures.

The finite inputs comprise 116,528 source/metadata bytes. Each synthetic image has at most four section records and three program-header records. Numeric addresses and extents control arithmetic checks, never memory allocations or physical accesses. No measured runtime or peak-memory claim is made.

The accompanying `metadata-validator-authoring-review.json` binds the full script, all source inputs, three exact extracted definitions, every expected reason, and all 21 top-level validator function bodies. It also records the author's zero-execution scope.
