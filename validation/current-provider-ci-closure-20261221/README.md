# Current NONBLOCK provider and heap analyzer bindings

The [NONBLOCK CI failure](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50825860692/job/156860119708) and [heap CI failure](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50825438812/job/156859410823) stopped on stale source identities. This change updates exactly three binding files after reviewing the actual upstream changes and rerunning the complete ordinary native campaigns. No HIA program, compiler lock, stack policy, capacity or test expectation changes.

## NONBLOCK source review and native qualification

The frame bridge in the original provider contract had SHA256 `3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778`; the current bridge has `25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6`. The old source is retained in Git at `506516d3af60f22a36f3b9a797a5c1bb312c3b2c`, blob `708348358e4854bbc9d9db8bd04e4dc107337e72`.

The bridge grows from 72 to 75 functions. Exactly three existing bodies change: `native_vfs_frame_bridge`, `native_vfs_newfstatat` and `nfat_path_resolve`. The additions are `native_vfs_getcwd`, `getcwd_read_word` and `nfat_cwd_emit`. They route fixed-root getcwd and resident-root metadata, normalize leading slashes and write bounded user output. The bridge's 13,712-byte context view and the existing NONBLOCK sidecar at [119040,119200) retain their shapes. Descriptor allocation, release and open-owner code are unchanged. All fourteen other pinned provider sources are byte-identical.

The NONBLOCK ABI changes only the frame provider's source identity. Its own ABI digest and that one provider pin are updated in the build helper. The helper still validates all fifteen exact sources and the complete ABI, recompiles the same HIA owner twice, admits its complete object, checks both exports and applies the unchanged stack rule.

| Fresh observation | Result |
| --- | ---: |
| Owner entry calls | 36,486 |
| Original-owner calls within that total | 36,459 |
| Compiled-control entry calls within that total | 27 |
| Original router calls | 16,396 |
| Raw host-Linux calls / fixtures | 1,208 / 604 |
| Complete call records independently reread | 87,424 |
| Original router objects preserved in the 24-object composition | 23 |

The original owner and router are actual native objects. The middle transport remains explicitly controlled; privileged bridge, privileged provider and guest executions are zero. Saved record replay adds no execution credit. The fresh build and host command both exited zero in job `1a29937c551-d253-4306`.

## Heap analyzer review and complete rerun

The current canonical analyzer adds an exact REP byte-encoding check and supports both qualified objdump operand spellings. Its policy is unchanged. The old analyzer has SHA256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`; the current analyzer has `5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb`. The historical file is retained at commit `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`, blob `21dc285a6edaff200e0207a59ad6c95a097646c6`.

The updated ownership checker binds the exact current analyzer and unchanged policy. Both analyzer versions independently produced identical complete reachable-function analysis on the same freshly qualified ownership library. The measured function requires 14,888 bytes, or 14,896 bytes from its caller before CALL. The unchanged 3x+4096 rule yields a standalone caller requirement of 48,784 bytes; this is not a whole-runtime admission.

The complete `test-native-brk-components` target passed: 835 initialization calls, 3,316 shadow calls and 1,365 combined-ownership calls. The REP regression passed twelve positive controls and rejected all 32 unsupported or mismatched encodings. These controls perform static analysis, with zero additional native or guest calls. Job `1a2993a2ce1-d253-4330` exited zero. The first launcher attempt used unittest discovery on a standalone CLI test and exited before any native campaign because no tests were discovered; it supplied no qualification credit.

## Reproduction and retained evidence

Use the unchanged qualified Core, views, subviews and disjoint compiler directories. Run the existing NONBLOCK workflow's build and host commands, and:

```sh
python3 -I -S -B tests/test_disk_init_boot_stack_repeat_decode.py --output build/repeat-decode
make test-native-brk-components PYTHON="python3 -I -S -B" \\
  HEPTA_COMPILER=/qualified/core/native-compiler \\
  HEPTA_LINK_VIEWS_COMPILER_DIR=/qualified/views \\
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/qualified/disjoint
```

`receipt.json` records the scope and compressed/uncompressed identities of seven complete original reports. `source-git-blobs.json` binds all 219 reread source files to Git blobs; only the three declared binding files differ from the validation base. Concurrent commit `bd78aaacb4bb6be69f100a2dbd850bcbcf286120` is preserved without modification. None is among the default runtime's 553 native build inputs. `ownership-checker-comparison.json` retains the exact old/new analyzer and library identities. Compression uses gzip level 9 with mtime zero.

This capsule retains complete reports. Large raw journals and guarded-buffer files remain at their recorded paths on the execution host; their complete replay was verified by the retained reports. The existing tests regenerate those artifacts. No physical heap commit, default runtime integration or guest qualification is claimed by these ordinary host results. Whole-Linux acceptance remains HOLD.
