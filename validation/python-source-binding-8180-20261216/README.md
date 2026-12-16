# Verified Python source loading

This change binds the project Python code used by the compile-only qualification helpers to the exact bytes whose identity is recorded. The scalar wrappers and ELF helper read each fixed dependency once, verify that byte string, and compile that same string into the module namespace. Existing dependency bytecode caches are not consulted at these load points.

The four CI recorders first require a clean working tree and HEAD equal to GITHUB_SHA, compare the checker source bytes with the Git blob at HEAD, and load those verified bytes. Original compilation, complete ELF metadata, text/ABI identity, command-stream readback, and complete input and output inventories remain enforced. The three scalar components retain their effect-0 contracts.

## Actual validation

An independent review of all nine frozen source blobs passed. The common scalar and ELF helper function-level AST comparisons found only build changed; the changes bind bootstrap loading and record its identity. All four workflow shell bodies and embedded Python blocks parsed successfully.

The executor directory was reset before the earlier four local reports were archived. Their summaries had been observed, but those full reports were lost. Four new compile-only regressions were therefore run from restored, digest-verified original CI inputs. These new complete reports are retained here as original text, with no large-integer JSON rewriting.

| Component | Native compiler invocations | Source inputs | Compiler inputs | Saved artifacts | Original object |
|---|---:|---:|---:|---:|---|
| linux_data_rlimit | 2 | 13 | 26 | 50 | unchanged |
| linux_mmap_hint | 2 | 13 | 26 | 50 | unchanged |
| linux_brk_preflight | 2 | 13 | 26 | 50 | unchanged |
| disk_init_elf_accounting | 2 | 20 | 43 | 74 | unchanged |

Every report records verified-python-source-bytes bootstrap loading and bytecode_cache_used=false. The original data, mmap-hint, brk-preflight, and ELF-accounting objects remain byte-for-byte identical to the previously retained originals. Two independent empty-PATH compilations per component and static linking were performed. Subject calls, native library loading, privileged execution, and guest execution were all zero.

The new CI recorder revisions require their own remote run; earlier CI receipts remain attributed to their original commits. This evidence does not qualify syscall activation, process ownership and synchronization, or complete Linux behavior. Full Linux acceptance remains HOLD and full_hia_rewrite_complete remains false.

See manifest.json for all source blob identities, report SHA256 values, and the independent review scope.
