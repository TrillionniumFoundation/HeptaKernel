# Fixed Linux architecture selector projections

## Result and scope

`tools/linux_kbuild_arch_profiles.py` derives explicit, bounded architecture selector projections from complete sources fixed to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It reads source text as data. Its output status is always `PARTIAL_PINNED_KBUILD_SELECTOR_PROJECTION_NOT_EVALUATED_KCONFIG`.

The new data checks actually completed with 77 requests, 1,252 assertions, and 15 rejection or unresolved controls. A separate public CLI invocation completed for the supplied UML request. A subsequent fixed-source stability check covered 24 direct projection programs, 40 selected assignments, two recursive or conditional assignments, and 24 conditional variable reads. All three calls exited zero; their original terminal records and complete outputs are preserved.

These are source and data results. This work executed no Makefile, shell macro, make invocation, compiler, native subject, Kconfig configurator, or old inventory method. It did not generate or activate any configuration and does not establish complete Linux inventory or rewrite closure.

## Why the old 21 labels are insufficient

The unchanged historical `tools/linux_kconfig_profile_matrix.py` obtains 21 directory names from the source lock and supplies each as both `SRCARCH` and `HEADER_ARCH` to a lexical Kconfig source classifier. Those synthetic directory profiles remain traceable in the complete saved source. They are not the same object as an explicit Kbuild invocation with a requested `ARCH`, variable origins, and host-machine input.

The fixed root Makefile first preserves or defaults `ARCH`, sets `UTS_MACHINE`, initializes `SRCARCH`, and applies five explicit aliases:

| Requested ARCH | Root SRCARCH | UTS_MACHINE |
| --- | --- | --- |
| i386 | x86 | i386 |
| x86_64 | x86 | x86_64 |
| sparc32 | sparc | sparc32 |
| sparc64 | sparc | sparc64 |
| parisc64 | parisc | parisc64 |

Other supported directory names remain literal at this stage. The root selector does not set `HEADER_ARCH` equal to `SRCARCH`. In particular, `ARCH=um` selects `arch/um/Makefile`; that file derives `HEADER_ARCH` from `SUBARCH` and normalizes its x86 forms. With the explicit fixture host token `x86_64`, the resulting source-path projection is `arch/x86/um/Kconfig`, not `arch/um/um/Kconfig`.

The public output keeps `root_selector_values_before_arch_makefile` separate from `direct_architecture_selector_projection`. Neither is labeled a complete post-include environment.

## Complete fixed inputs

`sources.json` binds 34 complete files totaling 255,646 bytes by path, size, SHA-256, and Git blob identity. It is itself fixed in the implementation. The set consists of the root Makefile, `scripts/subarch.include`, all 21 architecture Makefiles, nine supporting Makefile/Kconfig files, and the two historical HeptaKernel source-lock/profile-tool files. Every complete input is stored under `reference/`.

The Linux sources come from the fixed commit above. The historical HeptaKernel files are bound to commit `ae2d7ccd53fea55165b38628e81035de9cb53834`. The reader rejects symlinks, non-regular files, unsafe paths, oversized files, identity mismatches, encoding changes, and detected changes during a read. The complete inputs and manifest are read back after derivation. A control changes a comment outside the selected root range in a new isolated temporary tree and confirms that the complete Makefile identity check rejects it.

Primary source locations are:

- [Root Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/Makefile)
- [SUBARCH source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/scripts/subarch.include)
- [UML Makefile](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/um/Makefile)
- [UML Kconfig](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/um/Kconfig)
- [Kconfig Makefile fallback](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/scripts/kconfig/Makefile)

## Supported data interpretation

The request supplies exactly the schema, stage, variables, host_machine, and make_environment_override fields. The supported stage is `final_nonmixed_config_invocation`, without `-e`, external modules, mixed targets, or external `SRCARCH`, `HEADER_ARCH`, or `KBUILD_DEFCONFIG` overrides. Reaching that final recursive invocation is an explicit premise; the earlier recursion and helper effects have not been evaluated.

Only literal `ARCH` and `SUBARCH` tokens, with command-line or ordinary environment origins, are accepted. A defined empty `ARCH` remains empty under `?=`. A command-line `SUBARCH` survives the source assignment; an ordinary environment value is replaced by the source `:=` assignment without `-e`.

The parser recognizes the fixed host transformation as twelve sed rules and applies their restricted patterns to supplied data. It never calls uname, sed, a shell, or the process environment. The test host tokens are fixture data, not observations of this execution machine. The explicit target `ARCH=aarch64` remains a literal unsupported target; a supplied host token beginning with aarch64 can separately derive `SUBARCH=arm64`.

The lexer preserves complete conditional structure, line locations, selected assignments, and include obligations. The selected expression subset supports literal concatenation, simple variables, the fixed host-data forms, and the needed filter/if expressions. Unsupported expressions or unknown conditions remain unresolved; malformed structure and unsupported invocation requests are rejected.

### Fixed-source stability of assignment and conditional timing

The helper is not a generic GNU Make evaluator: it expands a selected `=` or `?=` right-hand side immediately and reevaluates a selected lexical guard for an assignment. That shortcut would be incorrect for arbitrary Makefiles with later dependency writes or conditional variables modified inside a body.

`selector-stability-proof.json` addresses this concrete risk only for the fixed direct projections used here. Across the 24 programs, the only selected deferred assignments are root `ARCH ?= $(SUBARCH)` and the literal `KBUILD_DEFCONFIG = comet_defconfig` in the hexagon Makefile. No selected subsequent write changes their dependencies. The selected conditional variable reads are limited to `ARCH`, `SUBARCH`, `SRCARCH`, and `KBUILD_DEFCONFIG`; no earlier selected write between a relevant condition and assignment changes the value that condition reads. Supplied host data is immutable within one derivation.

The proof includes every selected deferred assignment and conditional read, original locations, dependency checks, and complete input reread. It does not admit unselected dynamic effects or transitive includes. Changed source bytes fail the existing complete-file pins and require a new source review. Generic recursive-variable semantics and generic conditional-entry semantics remain unsupported.

## Direct default-name projections

For the fixture host token `x86_64`, the direct architecture assignments plus the fixed Kconfig-Makefile fallback yield the following names. A name does not establish that a corresponding file or merge target exists.

| ARCH directory | Projected KBUILD_DEFCONFIG |
| --- | --- |
| alpha | defconfig |
| arc | haps_hs_smp_defconfig |
| arm | multi_v7_defconfig |
| arm64 | defconfig |
| csky | defconfig |
| hexagon | comet_defconfig |
| loongarch | loongson64_defconfig |
| m68k | multi_defconfig |
| microblaze | mmu_defconfig |
| mips | 32r2el_defconfig |
| nios2 | 3c120_defconfig |
| openrisc | or1ksim_defconfig |
| parisc | generic-32bit_defconfig |
| powerpc | ppc64le_defconfig |
| riscv | defconfig |
| s390 | defconfig |
| sh | shx3_defconfig |
| sparc | sparc32_defconfig |
| um | x86_64_defconfig |
| x86 | x86_64_defconfig |
| xtensa | iss_defconfig |

The complete 26-row fixture matrix contains these directories plus the five root aliases, with origins, selected source paths, root/direct stage values, and remaining obligations. Host-dependent branches also appear in the finite request checks.

## Public API and preserved actual calls

`load_sources(repo)` loads and verifies the fixed source bundle. `derive(bundle, request)` returns one data projection. `verify_inputs(bundle)` rereads the complete fixed inputs. `request_for(...)` is a literal-request convenience function. Importing the new module declares functions and constants; the CLI runs only under its main guard.

The following public CLI call was actually made once against the supplied request and a previously absent output path:

```text
python3 -I -S -B tools/linux_kbuild_arch_profiles.py --repo . --request validation/linux-kbuild-arch-profiles-8180/example-request.json --output validation/linux-kbuild-arch-profiles-8180/example-output.json
```

`cli-terminal.json` and `example-output.json` retain that observation. Output paths are created exclusively; the CLI refuses an existing output.

The separate `tests/linux_kbuild_arch_profiles_data.py` call produced `data-checks.json`, `derived-profiles.json`, and `projection-examples.json`. Its literal expectations cover all directory/alias choices, host-normalization edge cases, command-line/environment precedence, empty and missing inputs, UML paths, unknown conditions, unsupported shell text, malformed structures, and complete-file identity refusal. The actual summary is 77 requests, 1,252 assertions, and 15 rejection or unresolved controls.

The stability method and original terminal are preserved separately. It checks structural source relationships and does not rerun the 77-request suite. The initial 26-request development observation is preserved under `history/`; its sole source revision changed the origin label from `provided_host_machine_observation` to `provided_host_machine_data`. The forward and reverse complete-source equality relation is recorded. No original result is rewritten as a result of the new source.

## Remaining dependencies and adoption boundary

Architecture includes are listed with their lexical guards, projected path when known, and whether their complete text was supplied. Their effects are not executed or transitively evaluated. For example, MIPS `arch/mips/Kbuild.platforms` is not in this bounded source set and remains an explicit obligation. UML's three includes and the supported x86 source snapshots also retain unresolved full-Make effects.

The tool does not evaluate root target selection, generated `.config` or `include/config/auto.conf`, Kconfig expressions, compiler probes, build recipes, config defaults/merge targets, or complete post-include environments. Unsupported condition inputs remain unresolved. A supplied source snapshot does not mean its full semantics were evaluated.

This package introduces the explicit source projection without changing the historical matrix, existing inventory results, root README, or completion ledger. Connecting it to an actual inventory entry point is the next source-adoption step. That integration must preserve the old lexical result and keep all remaining Make/Kconfig obligations visible; these data checks alone do not close the full configuration or inventory blocker.
