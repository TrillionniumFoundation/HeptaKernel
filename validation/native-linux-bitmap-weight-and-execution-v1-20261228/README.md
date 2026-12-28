# bitmap_weight_and: native execution evidence v1

This batch adds a separate native entry for the existing HIA bitmap_weight_and component. The original 63 source files, HIA module, ABI, reference model, corpus and SOURCE qualification inputs retain their exact bytes and modes. The shared native runner is unchanged.

## Actual results

| Layer | Retained result |
| --- | --- |
| Original SOURCE suite | 20 tests passed; 5,122 calls, 5,116 returns and 6 intentional admitted exceptions |
| New adapter data suite | 16 tests, 116 data refusals and 1,760 synthetic full-root observations passed |
| Native object construction | Two actual compiles produced identical subject bytes |
| Native admission | One actual admission-gate subject call |
| Actual HOST execution | 1,760 subject calls passed: 220 original cases at 8 alignments, 880 calls per export |
| Full input preservation | 739,232 root-and-guard bytes compared by HOST |
| Saved observation replay | All 1,760 retained records passed; zero new compiler, decoder, library load or subject calls |
| Guest executions | Zero |
| Default runtime integration / full Linux acceptance | Not integrated / HOLD |

The 32-bit and 64-bit names describe bitmap word profiles. Both entry points execute as ELF64 SysV native code, with the original readonly-view ABI and u64 return. The actual loaded subject text is 16,864 bytes, SHA256 `226868a3c43d050f05b8d4c66174456c18b6bb0409bf850a1af7726269ad4bd7`.

The historical ABI's candidate status remains unchanged. This separate batch records subsequent native execution; it does not rewrite historical SOURCE receipts or claim kernel-level acceptance. The six SOURCE exceptions are intentionally exercised source semantics, not missing HOST records.

## Original jobs and reports

The unique full SOURCE / adapter / BUILD / HOST / SAVED campaign is durable job `1a2bc63e6d5-49c7-787b`, authoritative succeeded with exit code 0 and complete output. Its original output directory is:

`/home/qq/heptakernel-work-01986b2a9987/production-config-recovery-v1/production-bitmap-weight-and-native-v1`

The complete data-only archive job is `1a2bc753841-49c7-7bdb`, authoritative succeeded with exit code 0 and complete output. It did not repeat native, compiler or guest execution. The archive preserves raw job response strings, complete reports, controllers, command and process logs, loaded-object evidence, complete root/guard observations, all SOURCE streams, saved replay and data refusal records.

| Original report | SHA256 |
| --- | --- |
| campaign.json | `76b2db162a203b1fb37b4c9209ad98f1496078701478b76f0880fda9d16c3585` |
| source20/report.json | `3971e82cb95cf683e74128323ed65474c03848dae3e0048e26d1877828ccde0d` |
| adapter16/report.json | `a7960880eb9a03af429eca07021e998bacbcd41efabce9638ed204a98be92477` |
| build/report.json | `eaac15cee25896ca65455c7e51a8cc90f4885489cfda8fc5bf2f88c471852936` |
| host/report.json | `360b4960f329205729cc48c7138a7beab3efa523bdaad27654e92dffeb34fb0a` |
| saved/report.json | `ce86f00f7e22140a77f116460d7af93dd5f3c34c8390e8b041b3db8d5b6f6d1a` |

## Complete archive

Concatenate `weight-and-native-evidence.part-000` through `weight-and-native-evidence.part-009` in numeric order. The resulting xz archive has:

- 8,199,456 bytes; SHA256 `1cb6d1cba076d9c8a227021f44c7ca48817f80a0d7e10fb0ac991672ea4633b2`.
- Git blob identity `ba8b19e275bc3b2374b5a269632f138291c8706f`.
- 4,008 regular members and 258,130,926 uncompressed payload bytes.
- Full member byte, mode and SHA256 readback, with all original inputs reread unchanged.

`weight-and-native-evidence.index.json` gives every part's size, SHA256 and Git blob identity. `weight-and-native-evidence.manifest.json.xz` records the complete regular-member inventory. `github-transfer-receipt.json` records immutable file versions and bounded read cursors used for publishing the exact archive parts.

The complete archive also retains the prepared source tree, all original 63 files, exact private-source derivations, the existing qualified toolchain tree, relevant executable bytes, and the independent local preflight supplement. Only the core and disjoint compiler profiles were used by this component; retaining the rest of the existing toolchain directory does not add compiler-execution credit.

The local preflight independently passed 16 data tests and executed no native subject. Its original environment error while trying to copy an unrelated already-published archive prefix is retained as a failed supplemental attempt; it produced no accepted result and did not affect this successful remote campaign. No counters from the supplemental preflight are added to the actual HOST totals.

Original absolute paths in reports are preserved. The archive is complete evidence of the original run; reports are not relabelled as an execution in a new extraction directory.

## Source and fresh entry

The eight new source and documentation files are listed by exact identity in the index. The private adapter and runner have complete forward-and-inverse derivations against retained immutable parents. The adapter includes every original case, both exact raw u64 arguments, the complete readonly root and all eight actual byte alignments.

See [native-linux-bitmap-weight-and-execution-v1.md](../../docs/native-linux-bitmap-weight-and-execution-v1.md) for the independent Make entry, source admission and HOST/SAVED commands. This batch adds no default boot owner, scheduler, post-deactivation work or guest campaign.
