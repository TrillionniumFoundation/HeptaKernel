# Phase-specific workspace mapping after loader-alias retirement

Status: **AUTHORED, UNQUALIFIED**. This is an ordinary HIA byte-buffer component. It has not been compiled, linked, stack-measured, loaded, called, or run in a guest. The complete source is [default_task_workspace_retirement.hepta](../src/default_task_workspace_retirement.hepta), with its exact identity and every function hash in [the ABI](../compatibility/default-task-workspace-retirement-abi.json).

The component checks three explicit table-data stages and constructs a workspace proposal only from two complete retired, unmapped tables. It preserves the absence of all five loader aliases. It does not retire an actual alias, install a table, write CR3, flush a TLB, authenticate a task, or grant a workspace lease.

There is a concrete remaining compatibility boundary: the old privileged retirement owner requires a legacy HKUSR001 claim and a guard backed at physical 0x7ff000. The new domain paging contract has a code-first role record and a separately admitted private guard within the resident interval. The old owner cannot simply be called on this new domain representation. Its source, mode and current-root checks, complete table scan, five clears, reload, and physical receipt remain unchanged. A separately versioned privileged integration must preserve those obligations before any real installation.

## Why a separate stage contract is needed

The earlier ordinary workspace mapping record retains all five initial loader leaves and adds 256 workspace leaves. It is a private initial-topology proposal. Installing it before the old retirement check would make the old whole-table scan reject the new leaves. Installing that complete initial proposal after retirement would restore the five aliases.

This component keeps the initial mapping record as checked reference data and reads separately supplied current table data. It never copies that entire initial proposal into a retired target. On success it takes only the 256 workspace words from the admitted mapping record. Every other candidate word comes unchanged from the complete retired table supplied in the new input.

The module has three exports:

| Export | Complete roots | Purpose |
| --- | --- | --- |
| native_default_task_workspace_retirement_check | input read320320, RAM work mut24576 | Check the full declared table-data stage of each task |
| native_default_task_workspace_retirement_prepare | input read320320, record mut369728, RAM work mut24576 | Construct a private proposal from two retired, unmapped tables |
| native_default_task_workspace_retirement_validate | input read320320, record read369728, RAM work mut24576 | Re-admit the complete source and compare every proposal byte |

All results are full u64 values. The prepare and validate signatures use six ABI words; check uses four. Complete legitimate storage is required even for a rejected declared length. Numeric physical addresses remain serialized values. No view address is extracted or compared with a physical address.

Check and validate preserve their read-only roots, but both can change the explicitly mutable RAM work through the original mapping checker. They are not globally write-free operations.

## Exact source and complete ordinary composition

The sole import is the unchanged native_default_task_workspace_mapping_check. Its complete 271,104-byte record contains the original 221,696-byte input snapshot, both 24,576-byte initial workspace proposals, and its complete header.

The new source uses the complete original object and all its providers, not a selected export or a rewritten provider body:

| Object | ABI records | External direct-call sites | Exports retained | Metadata bytes |
| --- | ---: | ---: | ---: | ---: |
| New retirement-stage caller | 4 | 1 | 3 | 1,312 |
| Whole workspace mapping | 4 | 3 | 2 | 1,312 |
| Whole workspace RAM admission | 4 | 2 | 2 | 1,312 |
| Whole initial domain paging | 3 | 1 | 2 | 992 |
| Whole domain ownership | 3 | 0 | 3 | 992 |
| Whole original E820 provider | 1 | 0 | 1 | 352 |
| Whole original reservation provider | 1 | 0 | 1 | 352 |
| Expected complete graph | 20 | 7 | 14 | 6,624 |

These are source-derived inventories, not measured native results. Seven complete objects fit the original capacity-24 ABI-record gate. The future strict builder must independently reproduce the complete mapping reference, preserve all eleven provider exports, and compare every original provider object byte. Object hashes remain unspecified until obtained from actual qualified compilation.

The mapping source is the unchanged 28,913-byte source with SHA-256 26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476. Its ABI is the unchanged 43,026-byte record with SHA-256 a300835f578b07d574458bee5e8ae952a80792fc08fe3639b40f22f928bfbf9d. The corrected mapping compile workflow belongs to candidate 259a3193b7da11f47e28673c738c064b49ef796a. Earlier RAM qualification does not qualify this larger graph.

The first actual parent-run mapping builder AST preflight for that checkpoint found a SyntaxError: global had been used as a dict keyword. Parent is preserving that failure and owns the equivalent explicit-key correction. The mapping HIA and ABI identities do not change. Any later native qualification must use the corrected complete strict reference; the earlier source-only reviews are not relabelled as executed syntax checks. This candidate adds no execution credit for that prerequisite.

There are thirty source functions. Five byte helpers are exact definition/call renames from the mapping source, and the pure leaf classifier is an exact definition rename from the old retirement source. Two helpers retain complete old bodies with explicit extent/name substitutions. Twenty-two functions are new. The ten original masking instructions are also preserved as an exact symbol-renamed sequence in wr_masked_equal. The ABI records full original and derived hashes and reverse reconstruction rules.

## Complete input and its trust boundary

The new input is one 320,320-byte read-only root:

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Stage header | 0 | 64 |
| Complete original mapping record | 64 | 271,104 |
| Task 0 current table data | 271,168 | 24,576 |
| Task 1 current table data | 295,744 | 24,576 |

The eight stage-header words are: HKDWST01, version 1, total input size 320320, task-0 stage, task-1 stage, table size 24576, task count 2, and reserved zero. Both stage values must be full-u64 integers in 0..2. Every other header word is compared exactly. A stage is not inferred from a successful receipt or from selected table words.

The original mapping checker receives two read-only sibling views of this input: the complete mapping record at [64,271168), and its exact embedded original-input snapshot at [320,222016). These overlap only as read-only views. The independent mutable RAM work never aliases them. Both read loans end immediately after the whole imported call, before any later table check or output write.

The complete original checker still validates both initial paging images and their complete original 128-byte receipts, both original owners, numeric root geometry and pairwise disjointness, and the original full RAM/provider relation. It also compares both complete initial mapping tables and its header.

Because the original input is taken from the record's own complete snapshot, its snapshot equality is structural self-consistency. It is not an independent observation of today's boot map, current domain, or installed root. Actual boot authority and protected pair provenance must independently bind those exact bytes. This component does not relabel a copied initial owner or mapping record as current physical ownership.

The two current table slices are independently compared with the admitted baseline by the supplied stage. They are also ordinary data. Even when their values match the expected hardware state, this function has not read hardware.

## Three explicit table-data stages

| Stage | Name | Five loader leaves | 256 workspace leaves | Remaining entries |
| ---: | --- | --- | --- | --- |
| 0 | INITIAL_LOADING | Original initial leaves | Exact zero | Complete initial domain topology |
| 1 | RETIRED_UNMAPPED | Exact zero | Exact zero | Complete initial domain topology |
| 2 | RETIRED_MAPPED | Exact zero | Supervisor RW/NX identity leaves | Complete initial domain topology |

Check accepts any individually valid pair of stage values. It can therefore describe a staged rollout in which the two supplied roots differ in stage. Prepare and validate require **both** to be stage 1, after complete source admission.

A valid stage 0 or 2 input passed to prepare returns -95. A malformed stage header returns -22 earlier. A table that contradicts its valid stage returns -5 before the prepare-specific -95 scope check.

All 3,072 words of each task are checked. There is no sparse scan of just the changed entries. The initial two-task proposal already binds both complete original tables, so no opaque table tail can introduce a parent, permission or backing address that was not admitted.

The five loader entries are low-PT indices 16..20, flattened indices 1552..1556. They map low virtual [0x610000,0x615000) and its shared supervisor high mirror. Their new-domain roles are code and data0..3; the stack is deliberately excluded. Original legacy claims encode stack first and code second. That original record format is not silently substituted for the new code-first domain format.

The workspace entries are low-PT indices 32..287, flattened indices 1568..1823. Each has the fixed corresponding physical page in [0x620000,0x720000), with supervisor writable, non-executable flags NX|3. Both adjacent guard entries, low-PT 31 and 288, flattened 1567 and 1824, remain exact zero in every stage.

A canonical initial table has 531 present words. Removing the five loader leaves leaves 526. Adding the 256 workspace leaves to that retired topology gives 782. These are authored counts, not observed hardware data.

The selected representation is before anonymous-parent activation. User-PD[1], flattened 2049, remains absent. A later live anonymous address space will not be accepted by this bounded initializer. Existing VM and usercopy checks remain intact; they require a separate versioned integration.

## Exact A/D rules and retained full tables

The original privileged retire_tables scan allows accessed bit 0x20 in a present parent and accessed/dirty bits 0x60 in a present leaf. An absent entry is compared with an all-bit mask. The shared runtime page_tables observer applies the same rule in both externally selected initial and retired stages.

The new ordinary check preserves that distinction. Its leaf classification is the complete unchanged retire_leaf body. Its mask selection and comparison are the ten original retirement instructions under explicit SSA and helper renames:

| Canonical entry | Bits ignored in supplied current data |
| --- | ---: |
| Present PML4, PDPT or non-huge directory parent | 0x20 |
| Present huge leaf or PTE leaf | 0x60 |
| Absent entry | None |

No address bit, NX bit, user flag, write flag, present bit, parent dirty bit or other reserved bit is newly ignored. In particular, a zero loader leaf or zero workspace guard cannot carry A or D.

The original runtime observer does more than this ordinary predicate: it performs full page walks, compares actual CR3 and receipts, binds independently expected physical allocations, checks retained private mappings and alias absence, and checks the original context. None of those obligations is removed or claimed by this new source.

The original old initial and retired whole-table checkers still reject stage-2 workspace entries. They are unchanged. The new stage-2 data relation is deliberately versioned rather than added as an exception to an old checker. Future hardware observation needs its own complete versioned contract, including all of the old provenance and page-walk obligations.

## Proposal construction and exact validation

Prepare first completes:

1. All three exact public shapes.
2. The full 64-byte stage header.
3. The whole imported mapping check with the complete original provider graph.
4. All 3,072 words of task 0 in its declared stage.
5. All 3,072 words of task 1 in its declared stage.
6. The requirement that both stages are RETIRED_UNMAPPED.

Only then does it write the private record. It clears the complete record, snapshots every source byte, writes every word of both candidate tables, writes header words 1..31, and writes the distinct HKDWRT01 magic last. No external import or ordinary refusal follows the first private record write.

For every candidate index:

- At indices 1568..1823, it reads the exact admitted initial mapping word.
- At every other index, it copies the complete supplied current word unchanged.

The old initial mapping record does contain the five loader aliases. Those words are never selected for candidate construction: at loader indices the source is the retired current table, whose five words were already required to be exact zero. No whole initial table copy can restore those aliases.

All 2,816 non-workspace words per task are preserved, including valid A/D bits in already-present entries. The 256 newly inserted workspace words are canonical and start without A/D bits. Validate compares every candidate word exactly; it does not mask candidate A/D bits. A later check of stage-2 current data can accept the original narrow hardware-bit allowances.

The output is 369,728 bytes:

| Region | Offset | Bytes |
| --- | ---: | ---: |
| Proposal header | 0 | 256 |
| Complete input snapshot | 256 | 320,320 |
| Task 0 candidate table | 320,576 | 24,576 |
| Task 1 candidate table | 345,152 | 24,576 |

The 32 header words bind all dimensions, offsets, source/target stages, workspace extent, changed indices, five-loader relation and guards. Words 24..31 are zero authority/operation/reserved fields. The record contains no READY bit and is not an HKLDR001 physical retirement receipt.

Validate repeats the complete source checks and then compares all 32 output header words, all 320,320 snapshot bytes and both complete candidate tables. Snapshot mismatch returns full-u64 -11; header or candidate mismatch returns -5. A legitimate A/D change in the input still changes the exact snapshot, so a previously prepared proposal becomes stale and must be regenerated. The validator never normalizes snapshot bytes to make an old proposal appear fresh.

The proposal's numeric parent addresses remain the original admitted table-root addresses. Moving table bytes into an output buffer does not rebase those parent entries or make that buffer the actual physical table allocation. Actual target binding is an external requirement.

## Refusal and mutation boundary

| Result | Meaning and priority |
| --- | --- |
| 0 | The requested ordinary relation holds, or the complete private proposal was constructed |
| Full-u64 -22 | Wrong public shape or malformed stage header |
| Imported nonzero u64 | Unchanged original mapping/provider refusal |
| Full-u64 -5 | Complete current table, proposal header or candidate table mismatch |
| Full-u64 -95 | Complete input is valid but prepare/validate was not supplied two retired-unmapped stages |
| Full-u64 -11 | Complete saved input differs after all earlier source/header checks |

Every prepare refusal preserves its complete record root. Every entry preserves the complete read-only input. Validate preserves the complete supplied record.

The mutable 24,576-byte RAM work can be changed by the original checker before a provider refusal or a later table, scope, header or snapshot refusal. A future model and host harness must retain those actual bytes. It must not claim all roots are unchanged on every error.

Success clears and fills only the exact private record extent. Declared allocation tails and guards remain outside the view. No pointer is intentionally invalid, no protected page is probed, and no machine code is modified. Ordinary source-level store order does not establish atomic publication, release synchronization or observation of intermediate stores.

## Complete 1 MiB lifetime accounting

The three simultaneous payload roots require 714,624 bytes:

| Stable partition | Offset | Payload bytes |
| --- | ---: | ---: |
| A: complete phase input | 0 | 320,320 |
| B: record, or earlier original-input workspace | 320,320 | 369,728 |
| C: original RAM scratch | 690,048 | 24,576 |
| Total | 0 | 714,624 |

That leaves 333,952 payload bytes in a 1,048,576-byte capacity. Adding two 64-byte guards to each root requires 715,008 bytes. If each guarded root is separately rounded to whole 4 KiB pages, the extents are 323584, 372736 and 28672 bytes: 724,992 bytes, 177 pages. Seventy-nine pages, 323,584 bytes, remain.

The original mapping input need not remain as a fourth live allocation:

1. While constructing the old mapping record, borrow A[64:271168] as its complete mutable output, B[0:221696] as its complete read-only input, and C as its RAM scratch. A's enclosing payload allocation is already large enough for the later phase input.
2. End every original call and loan. The complete original input is now retained in the mapping record's full snapshot. Only after this boundary may B's original-input lifetime end.
3. Fill A's separate 64-byte stage header and both complete current-table data slices, without modifying the retained mapping record.
4. Use A read-only, B as the complete new record, and C as scratch for this module. No live original input is overwritten.
5. Retain A and B until validation and the separately authorized consumer have finished. Updating A to later observations invalidates B's previous full snapshot. No active consumer can keep a stale view while the same bytes are reused.

These are exact ordinary-buffer lifetime bounds. They do not allocate a resident image region or grant a lease. In particular, the physical workspace is not usable merely because this component proposes its mapping. Before a real installation, the complete staging allocations must already be legitimate and mapped elsewhere under an independent bootstrap owner, or an independently proved lifecycle must make them available. The module cannot build its own initial mapping by dereferencing an unmapped workspace.

The guard/page example describes allocation boundaries, not a new stack budget. All four original stack banks remain outside this space and keep their fixed capacities. The old immutable 4 MiB disk snapshot remains intact; no snapshot bytes are reclaimed. Actual image fit, all root exclusions and whole-image stack analysis remain separate requirements.

## Original sources and compatibility retained

The fixed prior boot still has 110 storage/alignment directives and 21 layout assertions. The source layout's 17-page or strict-observer 18-page additive deficit for a second context plus a full 1 MiB validator is not retroactively erased. The new lifetime calculation is a separately bounded representation; it is not a claim about the actual linked end address.

The boot linker limit remains 0x5df000. The original disk snapshot [0x800000,0xc00000), complete reserved interval [0x7ff000,0xc01000), device and DMA regions, copy window, PMM exclusions and all old root checks remain unchanged. The complete guarded workspace [0x61f000,0x721000) is still an externally admitted reservation.

The original physical zero implementation still operates only under its own admitted current root, transition and physical-page contract. The old coordinator's per-page allocate, physical zero, retain order is unchanged. This proposal does not substitute a full look-ahead metadata plan for those actual operations.

The old publisher still needs its existing IF/mode, actual-root, parent, complete table and transition checks. A new current-task authority must select the right immutable domain and real root. The old singleton TLS state is not a two-task registry. Nothing in a supplied stage label, copied table or private header proves that selection.

## Required integration and qualification

The next strict compile must preserve every complete provider, all fourteen public exports, the original capacity-24 gate, full text and metadata binding, and each complete transitive native call graph. Each export must independently satisfy:

3 * (8 + C) + 4096 <= 65536.

Previous RAM, paging or mapping stack results cannot substitute for this graph. Future whole-image proofs retain boot65536, fault16384, syscall262144 and IRQ262144. No stack capacity, multiplier, reserve or call overhead is changed here.

An independent ordinary model and host campaign must cover all stage pairs, all 6,144 current words, all 6,144 candidate words, exact absent entries, original A/D rules, both guard leaves, the five loader leaves, every header field, whole-snapshot freshness, import refusal transport and all late RAM scratch effects. It must use complete valid allocations, retain true reused-root lifetimes, compare all guards/tails, preserve returns before assertions, bind complete original loaded text, and replay the full journal without additional subject calls. These are future requirements; no campaign has run for this candidate.

Actual runtime integration still requires authenticated current boot and domain provenance, a versioned domain-aware retirement consumer, actual five-alias retirement after successful ELF fills, dual-root binding, stable source snapshots, exclusion of all relevant concurrent users, actual table installation and local or wider translation invalidation as appropriate. It must then establish and eventually revoke an exclusive workspace lease. Phase labels and proposal magic provide none of that authority.

At this checkpoint the compiler, native gate, subject, physical-operation and guest counts added by this authoring work are all zero. The component supplies a complete ordinary stage relation and a retirement-preserving candidate. Physical retirement, actual mapping, lease acquisition/release and full Linux acceptance remain **HOLD**.
