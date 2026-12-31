# Six-frame private lease source/data evidence

This directory retains the complete original source/data runs for `native_disk_init_exec_frame_reserve_v1`, abort, and handoff, together with exact source snapshots, every original PMM interpreted-call trace, all case inputs and outputs, and original command streams.

The executable subject count is zero: no generated native object or ELF was executed, and no guest was started. Source interpretation does not qualify a hardware publication or a default syscall-59 implementation.

## Observed results

| Run | Groups | Top-level cases | Original PMM source calls | Result |
| --- | ---: | ---: | ---: | --- |
| Original source/data run | 8 | 63 | 238 | PASS, exit 0 |
| Enhanced source/data run | 9 | 68 | 278 | PASS, exit 0 |
| Syscall route source check | — | 9 | 0 | PASS, source route ends at -38 |

The enhanced run records writes across buffer roots and retains three source-only weakening controls for geometry, handoff stage, and READY ordering. Both test versions remain in the capsule. Full before/after pool, official metadata, work bytes, provider requests/replies, and provider state transitions are retained per case.

The route run retains thirteen complete source inputs. Its two selector tests use explicitly identified import sentinels; the final VFS dispatcher is interpreted from the actual source. These are source checks, not an executed composed syscall.

## Exact capsule

- `evidence.tar.xz`: 283,260 bytes; SHA-256 `325df7e1954fd00d827e6f9137456feac2320f251aabdbe9453240ac568f753c`.
- `manifest.json`: all 1,014 regular-file members, 37,338,611 uncompressed file bytes, with each original mode, size, and SHA-256.
- `restore-readback.json`: actual complete restoration verified all 1,014 member bytes and modes. The source files were mode 0600 on the operator host; the archive preserves those original modes.
- `reader-check.json`, `reader-check-index.json`, and `reader-check.tar.xz`: exact reader commands, complete stdout/stderr/exit codes, full corrupt-archive negative input, and its refusal before any output directory was created.

The original local clone failure (exit 128), successful direct fixed-commit fetch, and an initial packer failure (exit 1, incorrect 0644/0755 mode assumption) are retained. The corrected packer admitted the observed 0600 source modes without changing the original files. Failed streams were not overwritten.

Restore without executing any archived source:

```sh
python3 -I -S -B tools/restore_disk_init_exec_frame_reserve_source_evidence_v1.py \
  --output /absolute/fresh-evidence-directory
```

The reader verifies the compressed identity, exact member set, every payload hash and mode, and the complete restored readback. Source/data reruns are separate explicit actions documented in [the interface description](../../docs/disk-init-exec-frame-reserve-v1.md).

## Remaining ownership obligations

There is one authoritative work root. A copied PRIVATE_READY buffer is not globally revoked when the authoritative buffer becomes TERMINAL_OWNED; copies must never be consumed as additional leases. The future transaction caller must keep the lease in its exclusive private arena and transfer it to one terminal owner.

The six new data frames remain separate from shadow page-table ownership. This capsule establishes no old-image release contract, live hardware commit, complete machine-code graph stack bound, or default runtime adoption. Those obligations are not inferred from the earlier capture/prepare graph.
