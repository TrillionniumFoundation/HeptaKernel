# Domain-owner compile-only qualification

**Authoring status:** the versioned domain-owner source has not yet been compiled or executed. This workflow requires a future same-HEAD COMPILED receipt; neither source review nor the upstream paired-pool compile result qualifies this new object.

## Narrow trigger and original foundation

The workflow is `.github/workflows/native-default-task-domain-owner-compile.yml`. Pushes use `codex/hia-task-domain-owner-compile-*`, with a separate job ref-prefix guard that also applies to manual dispatch. Source-only branches and main/PR do not invoke this workflow.

The original 45-minute limit, non-cancelling concurrency, pinned checkout action, Ubuntu24.04 / Debian trixie slim environment and original compiler/ELF tools remain. The entire five-producer sequence is preserved: core, kernel, views, subviews and disjoint. Upstream revisions remain Hepta core f33d8da316de8fdf27b504371f1a5310997ff548 and kernel 565ee9bb13c06e6aaf748611747617379b76c4c2. Checkouts remain under existing ignored .toolchain paths without new ignore rules.

The original producer commands and final qualification checks match the passed paired-pool workflow apart from this component's output-directory names. Core B1/B2/B3 and empty-PATH native successors are reread; each view compiler retains three successor rebuilds and four byte-identical native executables. All five producer outputs are retained, including views and subviews even though the new subject uses only disjoint.

## One complete ordinary object

`tests/default_task_domain_owner_build_support.py` double-compiles the new source with an empty PATH. The intended admitted graph is one object / three ABI records / zero external relocations under original capacity24. Its three exports are domain_owner_init, domain_owner_check and pair_owner_check, with exact public names from the ABI.

The builder binds all eighteen derived helpers to their complete original source/function hashes and exact definition/call renames. It also pins six unchanged old consumer sources: user-memory claim, user paging, VM frame, usercopy plan, usercopy frame and anonymous ownership. None is replaced or compiled into this subject graph as an imported original object. Derived source custody is not a claim that an old native object was linked.

Original gate source/object/text/lock, its complete 256-byte response and workspace are reread. The admitted list contains one sealed memfd object with seal mask15; order must be [0], and every response byte after offset40 is zero. The static link uses exactly that admitted input.

The subject must be ELF64 ET_DYN with no undefined or dynamic relocations. All three exports identify the same complete original text, which is required byte-for-byte unchanged, without inserted text. Its .hia.abi section is exactly 992 bytes with type PROGBITS, flags0, alignment8 and record counts [3]; it equals the original object's metadata without padding.

The new subject library is never CDLL-loaded and no subject export is called. Original released compiler qualifications and original cap24 gate loader/execution remain intact. Therefore the receipt deliberately does not claim whole-job zero native execution or zero CDLL use.

## Complete stack and same-HEAD readback

All three complete linked export call graphs are measured afresh using the unchanged analyzer and policy:

```text
one-call peak = 8 + C
required = 3 * (8 + C) + 4096 <= 65536
```

No helper's old bound or upstream paired-pool standalone result substitutes for this measurement. Partial results and an actual failure remain in standalone-stack.json. The external 16384/4640/49408 roots are not native stack allocations. A future complete runtime still needs independently proven boot65536, fault16384, syscall262144 and IRQ262144 with the same factor and reserve.

Preflight requires HEAD==GITHUB_SHA and clean tracked/untracked state, resolves and snapshots the full actual source closure, and syntax-checks the Python input files. CI inputs separately bind the workflow, this document, ignore rules and five bootstrap entries. No source count is guessed from an earlier component.

The final step invokes strict native.verify, reruns the five original producer validators, and checks the component's core/disjoint compiler identities. It rereads all three export records, entire static text/metadata, admission artifacts, stack reports, complete source/output sets, original Git blobs and tools. HEAD and clean source state must still match.

The final receipt is build/default-task-domain-owner-ci/report.json, schema heptakernel.default-task-domain-owner-compile-ci.v1, status COMPILED. Log markers are HEPTAKERNEL_DEFAULT_TASK_DOMAIN_OWNER_COMPILE_RECEIPT_BEGIN and HEPTAKERNEL_DEFAULT_TASK_DOMAIN_OWNER_COMPILE_RECEIPT_END. It records two component-object compiler invocations, one unchanged cap24 admission and actual complete stack measurements, separately from zero subject entries.

Every producer/component command retains full stdout/stderr, original arguments, timing and status. Always-running preservation inventories all existing original outputs, including failures and partial stack/object artifacts, without inferring a successful compile or subject count. All complete producer and component directories, snapshots, environment, command logs and receipts are uploaded on success or failure.

## Scope and command

The subject has zero imports, zero original-provider entries, zero physical-page accesses or bootstrap allocations, zero privileged subject operations and zero guests. Compilation does not authenticate firmware, unique live allocation authority, task identity or actual mappings; old VM-consumer compatibility and runtime qualification remain false. Full Linux acceptance remains HOLD.

```sh
python3 -I -S -B tests/default_task_domain_owner_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/default-task-domain-owner-native
```

The same script accepts only --verify-report build/default-task-domain-owner-native/report.json for strict saved-report readback. Neither path calls a new subject export. Ordinary fully allocated-buffer behavior and actual hardware/context integration require separate review and qualification.
