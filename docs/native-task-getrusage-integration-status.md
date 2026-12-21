# Native HIA getrusage integration status

## Published standalone update — 2026-12-20

Published main
[`89c7724ebb024ab33f052d32e7ceaf36306a4610`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/89c7724ebb024ab33f052d32e7ceaf36306a4610)
includes the additive [stack-v2 implementation](native-task-getrusage-stack-v2.md)
and the separate [serialized accounting owner](native-task-accounting-owner.md).

| Complete standalone graph | Original required stack | Stack-v2 required stack | Capacity and rule |
| --- | ---: | ---: | --- |
| Owned-page planner | 65,104 bytes | 56,272 bytes | Unchanged 65,536 bytes |
| Owned getrusage copyout | 72,880 bytes | 62,416 bytes | Unchanged 65,536 bytes |
| Captured-frame owned getrusage | 80,656 bytes | 65,344 bytes | Unchanged 65,536 bytes |

All rows retain `3 * (reachable_stack_bytes + 8) + 4096`. The additive
campaign completes 834 planner, 129 copyout and 128 frame entries:
**1,091 subject entries**, plus **three separately counted compiled controls**.
The complete saved replay passes with zero additional entries. The seven
unique production objects and 192 source inputs are retained in the
[stack-v2 evidence](../validation/native-task-getrusage-stack-v2-20261220/README.md).
Ordinary terminal doubles provide no actual user-byte-copy or guest credit.

The separate accounting-owner r2 campaign completes **2,194 native entries**
and saved replay across three objects, with a maximum required stack of
**23,824/65,536 bytes**. Its supplied PID/incarnation/revision checks establish
serialized record identity and freshness, not authenticated current-task
acquisition or live scheduler sampling. Its evidence is retained in the
[owner campaign](../validation/task-accounting-owner-20261220/README.md).

These are separately qualified components. A local owner-to-getrusage
composition is incomplete and has no qualified host subject campaign.
It is outside this published source and its accepted evidence.

Standalone stack capacity is therefore closed for the exact stack-v2 graphs.
Default syscall 98, live accounting, actual runtime caller/stack ownership,
physical ownership and real guest transfer remain unqualified. No component
result is promoted to full Linux acceptance.

The same published checkpoint still selects the 97-object default image.
Its GS/SYSCALL startup component has independent guest qualification, while
the separate default-runtime98 candidate remains unaccepted. The local
loader-alias-retirement coordinator and its 16-file package are awaiting
recovery and independent integration readback and are absent from this
published snapshot.

The historical batch totals and original stack measurements below remain
unchanged and source-specific; they do not include the new standalone
campaigns.

The historical batches below record completed local component evidence reviewed
on December 20, 2026. Mapped copyout, captured-frame publication and an owned-page
transport are implemented. Default syscall 98 routing and complete Linux
`getrusage` behavior remain open. The totals below cover only the three listed
batches; earlier accounting primitive campaigns retain their separate records.

## Implemented component boundary

The ordinary mapped coordinator selects supplied SELF, reaped-CHILDREN or
THREAD accounting through the retained low32 selector, constructs a complete
144-byte x86-64 record, and copies it into one caller-admitted 4096-byte page.
The captured-frame composition obtains number, selector and destination from
the retained disk-runtime frame adapter and publishes handled results through
raw RAX. Valid-selector component `EINVAL` failures remain internal
dispositions; unsupported selectors can publish Linux `EINVAL`.

The frame source is 23,810 bytes at SHA256
`113313b75a573b0b6702bcdf02aa4ab82b53f48e76d7bf0d88a1c629633fdd8a`.
Its graph has four objects, nine ABI records, six exports, three external
relocations and 3,008 metadata bytes. The adapter body is retained with
declared private function-name changes. RDI/RSI map raw72/raw80 to saved24/saved32.

The separate owned transport composes the original values-step, resource
values, owned-page planner, ownership checker and raw privileged terminal.
Its six-object production graph is fully compiled and bound. It stages 144
bytes and preserves the existing complete/partial-prefix status contract.
Ordinary host execution uses explicit terminal doubles; it does not execute
the privileged production library or copy actual user pages.

See the [mapped contract](native-task-getrusage-mapped-copyout.md),
[frame contract](native-task-getrusage-frame.md), and
[owned transport contract](native-task-getrusage-owned-copyout.md) for exact
preconditions, preservation and status ordering.

## Completed evidence and counting

| Batch | Top-level HIA entries | New host Linux calls | Successful saved readback |
| --- | ---: | ---: | --- |
| Original mapper/frame reference comparisons | 54 + 72 = 126 | 21 | Both comparisons |
| Fresh cached full host campaigns | 409 + 231 = 640 | 0 | Both complete campaigns |
| Fresh cached reference comparisons | 54 + 72 = 126 | 21 | Both comparisons |
| Owned transport with ordinary terminal doubles | 129 | 0 | Complete host campaign |
| Total across these batches | 1,021 | 42 | Replays add zero subject calls |

Each frame reference comparison reuses its own mapper's 21 Linux observations.
Reuse adds no execution credit. The two separate mapper reference runs account
for the 42 actual Linux calls. These observations use the executing host's
Linux kernel, rather than executing the pinned source baseline.

The owned campaign has 127 cases and 129 entries: 116 use the original planner
and 13 use a controlled planner. Its 82 nested ordinary terminal-double calls
are included inside those top-level entries. They are not 82 additional
coordinator entries. Its 125 earlier interrupted returns and 124
journal-verified entries remain failed history and receive no complete-campaign
credit. The interrupted original mapper/frame r1/r2/r3 campaigns likewise
remain separately retained. Their lower bounds do not become successful
campaign counts.

All results above use ordinary host allocations and supplied accounting.
They establish **zero guest executions, zero real privileged-terminal calls,
and zero scheduler accounting acquisitions by HIA**. The subsequent owned-frame component is recorded separately below. Real guest
execution is not credited by the host component evidence.

### Exact archived identities

| Archive | Bytes | SHA256 |
| --- | ---: | --- |
| [Original references](../validation/task-getrusage-native-20261220/references/evidence.tar.xz) | 744,620 | `c6208fbd14b29e007810c1a9a73f8676440998ec8d43d272166a2f94e7a38cc6` |
| [Qualified cached version](../validation/getrusage-cached-observers-v1-20261220/qualified-r2/evidence.tar.xz) | 3,371,724 | `9dfafb46ecb5c6741d9f956da277ef51bf0f50ff859c7af20cd50998a61e3ff7` |
| [Owned transport](../validation/task-getrusage-owned-copyout-20261220/evidence.tar.xz) | 2,032,148 | `f7bac9eb2fad3d111e7aa02bf9b0cac4b34729ee28ff81c1b74befec9ca5944b` |

The original receipt binds 357 payload files plus its embedded manifest. The
cached archive retains 1,801 fully read-back members and six successful saved
replays; it preserves 119 current source inputs and the original 80-file
core/disjoint compiler custody. The owned archive retains 1,896 payload files
plus its embedded manifest, including 175 frozen source inputs, original
failures and compiler-validation material.

The cached version changes only observer import-head parsing through an
explicitly versioned immutable-byte cache. Fresh input reads, closure probes,
critical AST checks, case counts and complete observations remain intact.
Whole-object and linked-library bytes match the original builds. The initial
packaging failure was a command/interpreter path identity discrepancy; its
original source, receipt and replay logs remain retained. It adds no execution
credit. The corrected `qualified-r2` package passed full-member readback and a
separate archive-only CLI verification.

The new cached Make/workflow definitions have passed static and independent
review, with 122 exact trigger/receipt paths, preserved action/compiler pins
and all six saved replays. **No remote CI execution success is claimed by
that static review.**

## Subsequent captured-frame owned component

The [owned-frame evidence](../validation/task-getrusage-owned-frame-20261220/README.md)
adds 128 complete ordinary host entries over 125 cases. The graph split is
104 ordinary, 13 planner-double and 11 values-double entries. There are 54
handled returns, 53 internal refusals, 12 shape/version refusals and nine
unsupported syscalls; handled publication comprises 28 success, 21 EFAULT and
five EINVAL results. Its 54 nested terminal-double routes are not extra
top-level entries. Independent saved replay verifies the original 128 entries
and adds zero subject, Linux or guest calls.

The complete six-object production graph retains the original owned function
body and the frame adapter with deterministic private renames. All 185 current
source identities, eight exported stack graphs and complete linked text are
bound. The archive contains 1,448 payload files plus its embedded manifest;
its 1,671,652 bytes have SHA256
`eedb1e90f27a57a7ef46e7e40ede77d68e02a51aaf4ba5b9089104dfb95085e3`.
Every payload name, mode, size and hash has been independently read back.

The earlier three-batch subtotal remains 1,021. Including this new component,
the continuation has **1,149 top-level host HIA entries and 42 actual Linux
calls**. Production privileged calls and guest executions remain zero in
these host campaigns. Default dispatch and live accounting remain open.

## Independent cold reproduction and exact-commit CI

The [AI395 reproduction](../validation/task-getrusage-owned-ai395-20261220/README.md)
cold-builds the locked producers and the six-object owned-copyout graph.
Every production object and all 191,708 text bytes match the original graph;
the 175 current sources, complete archive and saved native replay are bound.
A second fresh cold bootstrap uses the exact proposed CI sparse patterns and
materializes both 729-file producer input sets. All six commands return zero.

The [owned CI review](../validation/task-getrusage-owned-ci-v1-20261220/README.md)
binds 191 Git inputs and independently executes the complete source-check
target. It retains the original 129-copyout/128-frame campaigns and four
saved replays as workflow requirements. Its reconstructed sparse evidence
contains every one of 3,237 files: 3,116 exact base-archive members plus 121
delta members, all reread. No new kernel component host, Linux reference or
guest entry is added by these builds and reviews. Actual GitHub Actions
success remains separate from source review and the AI395 execution.

## Original stack scope and remaining integration obligations

The next four rows describe the original graphs. The additive stack-v2 bounds
are recorded separately in the published update above; original measurements
and their historical qualification scopes are unchanged.

| Component | Required bytes | Capacity represented by evidence | Scope |
| --- | ---: | ---: | --- |
| Mapped copyout | 29,152 | 65,536 | Standalone exported graph |
| Captured frame plus mapped copyout | 37,504 | 65,536 | Standalone exported graph |
| Owned-page copyout | 72,880 | 262,144 source-declared bytes | Component feasibility only; 65,536-byte standalone remains HOLD |
| Captured frame plus owned copyout | 80,656 | 262,144 source-declared bytes | Component feasibility only; 65,536-byte standalone remains HOLD |

All profiles preserve the rule `3 * (reachable stack bytes + 8) + 4096`.
The owned profile binds the existing `syscall_stack: .skip 262144` declaration
and the original policy. It does not prove the actual linked runtime image,
caller debt, stack ownership or nesting. An additive fixture must establish
its own actual linked region and complete call-path bound before guest
qualification. No default runtime stack has been qualified by these components.

The runtime must supply authoritative coherent accounting for the actual
current task and its reaped children. It must authenticate writable page
ownership and virtual/physical relationships, serialize mutation, and provide
private scratch lifetimes. The owned transport's request backing must be
physically disjoint from every destination page, in addition to its existing
terminal mapping, CR3 and IF/DF preconditions.

Default syscall 98 routing needs an integration that preserves the distinction
between handler disposition and published Linux RAX. The resulting full image
requires exact object/source binding and its actual syscall-stack proof.
Fresh guests must then exercise captured arguments, complete returned frames,
records, physical partial prefixes and refusal preservation. General task and
thread ownership, concurrency, faultable usercopy, x32/compat behavior and
complete Linux accounting semantics remain open. Full Linux acceptance is
**HOLD**.

## Whole-rewrite ledger remains HOLD

All 17 whole-system gates, 347 source-family rows and 422 x86 syscall-table
rows remain pending as complete obligations. `inventory_complete` and
`full_rewrite_complete` remain false. The source-family counts are arch 21,
drivers 144, fs 76, net 66, security 13, kernel 22 and mm 5. These overlapping
inventories are neither completion percentages nor an exhaustive enumeration
of every Linux behavior. A bounded `IN_PROGRESS` syscall row does not close
its obligation.

From the repository root, the exact checker command is:

```sh
python3 -I -S -B tools/check_closure.py --root .
```

The earlier sparse-checkout readback returned exit 2 and status `HOLD`, with
mechanical and independent completion false. At that earlier snapshot it
reported 602 missing-or-empty historical evidence references. Those historical
diagnostics are not newly failed executions. The three archives named above
now have their own complete readback; a full current checkout still needs
separate complete-ledger verification.

README, this status document and the coverage ledger are outside the frozen
original 97/107, cached 106/119 and owned 175 source closures. Updating these
status records does not change the qualified implementation inputs.

## Static non-HIA source inventory

The closure checker counts executable sources under `src/` and `arch/`
without deciding whether each is a runtime implementation, bootstrap,
transport or independent observer. All 41 remaining paths in this snapshot
are under `arch/x86_64/`. Their complete bytes also match the published base
`57c37b9d38edb8dc0ff7a35ecb11ddc1320dc055`. This classification is static
review, not executed qualification.

| Category | Files | Practical meaning |
| --- | ---: | --- |
| Runtime bootstrap | 1 | `disk_init_boot.S`: default runtime entry, transport and remaining orchestration |
| Test bootstrap | 1 | `boot.S`: independent bare-metal bootstrap and selected test observers |
| PIT fixture | 4 | Bounded interrupt/task/FD qualification bridges, not a general scheduler |
| Native adapter | 6 | Adapters and observations around HIA CR3, IDT, TSS, PIC/PIT and syscall setup |
| Network adapter | 2 | Payload views, ABI/lifetime transport and observation around native packet owners |
| VFS transport | 15 | Fixture privilege wiring, request/view transport and call orchestration |
| VFS observer | 12 | Ten actual-user observer files and two post-exec observation files |

### Bootstrap requirements and remaining runtime work

`tools/build_disk_init_runtime.py` selects `disk_init_boot.S`. Its `_start`
and `protected32` path establishes the Multiboot handoff, initial GDT,
supervisor identity map, control-register state and 64-bit entry before a
normal native HIA call can run. These steps are required by the current boot
pipeline. Replacing this present boundary needs a qualified entry/producer
contract for the earlier machine state; it is not a permanent exemption from
the full-HIA objective.

The same file contains later runtime behavior that needs separate treatment:
loader-alias and timer invocation counters/status stores, phase publication
around user entry, callback result selection, call/view marshaling, fault
register capture and terminal `cli`/`hlt` transport. These are concrete
remaining integration or machine-boundary obligations. Existing HIA providers
already perform the admitted memory, descriptor, paging, device, user-return
and VFS operations. Calling the whole file bootstrap would conceal this
distinction.

The other 40 paths are qualification fixtures or component adapters. Their
presence does not mean their native subjects are missing: the `native_*`
adapters surround HIA-owned privileged operations, while twelve VFS files
provide independent observations. Full-HIA closure must account for each
executed role and its declared boundary. This inventory neither removes
paths from the current checker nor grants runtime acceptance from comments
or filenames.

### Exact source identities

Each path is repository-relative. SHA256 covers the complete file. Byte
counts and Git blob identities were matched to the published base above.
No enumerated source was edited for this review.

| Path | Category | Bytes | SHA256 |
| --- | --- | ---: | --- |
| `arch/x86_64/boot.S` | Test bootstrap | 275877 | `84338cd0d19bad6cd313b9eeefbf690609bef1f968017f1ee5a0b56573682284` |
| `arch/x86_64/disk_init_boot.S` | Runtime bootstrap | 22996 | `f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99` |
| `arch/x86_64/guest_pit_cpl3.inc` | PIT fixture | 25475 | `9893df6ad36b4d2607ad245f04f3592a1b357986343b80a915c72231f506bbc8` |
| `arch/x86_64/guest_pit_dispatch.inc` | PIT fixture | 4913 | `8f5ac69553bad17b87c0777cfd4aa43c2f21b9dfb35b1220a46f35a93fb68745` |
| `arch/x86_64/guest_pit_fd.inc` | PIT fixture | 18983 | `233851e3663cf23597533045ac46d05f1f474c5375f8f124c1bc92656010bd5b` |
| `arch/x86_64/guest_pit_irq.inc` | PIT fixture | 5046 | `d326111b42dcbc6d12c9df3f864a74af367f2af7510ad47e852f8991734943d0` |
| `arch/x86_64/native_cr3_switch.inc` | Native adapter | 3039 | `5198d3fc86a1dc492ccae0be0ff543129647d3da6a2149cf19b92b19a330932f` |
| `arch/x86_64/native_idt_load.inc` | Native adapter | 2986 | `302d06e3a3200db88567deff26b096ae50f74644ab26837c909f47d77455c42b` |
| `arch/x86_64/native_pic_eoi.inc` | Native adapter | 733 | `b4de2489aeea7b0c85b65bb3d2ba8799ffa55bb08c42066ac01edb155809de0e` |
| `arch/x86_64/native_pic_pit.inc` | Native adapter | 3601 | `27e9fb1d0f4468ca32c83eecdc2fc6df3954ec57eead7e933e0b352b61b9d1b9` |
| `arch/x86_64/native_syscall_setup.inc` | Native adapter | 7776 | `c369ccd6b9c0d37cc7867e449621772d92fb0c15d188465170f55dc748665b2b` |
| `arch/x86_64/native_tss_load.inc` | Native adapter | 3304 | `5a7d2fbba9c45a4b173b39cca3c4dfc08134a9d5e05713d1e73231d6387f91ea` |
| `arch/x86_64/net_ipv6_views.S` | Network adapter | 1272 | `1881342c3904326a05668ea470cff8e97bb4376cd5374aedf86de0bf3994ff80` |
| `arch/x86_64/net_tcp6_views.S` | Network adapter | 1949 | `c5ac4e27cfa9446a1067e8de0872b00da213b8c797d462a043d8909effe91090` |
| `arch/x86_64/vfs_guest_alias.inc.S` | VFS transport | 6407 | `9fa89f2b4d946c7545258bcb733c57181917c143168052ac696b2e9c16e4c6f2` |
| `arch/x86_64/vfs_guest_close.inc.S` | VFS transport | 17459 | `1291136ab7e70c6b4115b8317894fc8797e8ab07c13fa698346d242d6e30e054` |
| `arch/x86_64/vfs_guest_exec_return.inc.S` | VFS observer | 1497 | `3eb531a4c6c59c9b71e9ed8898f13791d904050928ee5531663b77f24fb2526b` |
| `arch/x86_64/vfs_guest_fcntl.inc.S` | VFS transport | 13672 | `4a9df3c1b03bf945ef8dd5a759e49bfd763331813f811406795cbd724ea92149` |
| `arch/x86_64/vfs_guest_fd_exec.inc.S` | VFS transport | 19031 | `2fc6261cd88ac97c2cf9d19cddae95e8794bd0926e56ddb36cd8352e88a4b5f0` |
| `arch/x86_64/vfs_guest_fd_exec_user.inc.S` | VFS observer | 2341 | `568ca6181047cf53f1cdc6f1724a4be7a068900cf319de2779872691ec2d6f87` |
| `arch/x86_64/vfs_guest_file_exec.inc.S` | VFS transport | 13818 | `bb169c55a1327e60f1a059216044047e77a21756370eb955997ce40dfd5cd047` |
| `arch/x86_64/vfs_guest_file_exec_user.inc.S` | VFS observer | 3013 | `20684ebd1192119efa5daa7576f42013ff9e493e7947700f0410b4102ee8a840` |
| `arch/x86_64/vfs_guest_file_reexec_observer.inc.S` | VFS observer | 1978 | `2bbc067dca84ac71038b35f0caed4faf4b98d76f1515caad78583afad2bec8be` |
| `arch/x86_64/vfs_guest_io.inc.S` | VFS transport | 14096 | `dcbb33825f4b803fa192ae4454794793680ca60ad7d500cddc865152fed267dd` |
| `arch/x86_64/vfs_guest_io_user.inc.S` | VFS observer | 6322 | `b3b9e8685a8d2bf697ba5bd76b608586787a337bfb13d0e432007f88cd4dde2b` |
| `arch/x86_64/vfs_guest_native_capture.inc.S` | VFS transport | 5671 | `c8f366a55ae48d1c0b0e09e6044c2b982c83957b140bb183ae99e9f6c0e9b304` |
| `arch/x86_64/vfs_guest_native_return.inc.S` | VFS transport | 11324 | `2dd32176028e0c65fd5200df264df83c8d19754b68ed7a15a1108f5ff4d25453` |
| `arch/x86_64/vfs_guest_open.inc.S` | VFS transport | 26254 | `75767d40209d395463b38fe3479a22bb80d41fe3f0d991dcd5dfcc801ba83dc8` |
| `arch/x86_64/vfs_guest_open_iov.inc.S` | VFS transport | 6358 | `3411b60c78a337dc8348a9389282eee66839de62592f7472000398e11ed6164a` |
| `arch/x86_64/vfs_guest_open_otrunc.inc.S` | VFS transport | 2848 | `3efd52626cf1e5094703aebacf743d39e8bffe9d9c769d0a0a97bd911daec409` |
| `arch/x86_64/vfs_guest_open_otrunc_user.inc.S` | VFS observer | 12793 | `b674753bc9871ab769d650a2f48f02b8f19e0b2a0a7a758cd0ed81a08efb8eb3` |
| `arch/x86_64/vfs_guest_open_pio.inc.S` | VFS transport | 4680 | `9844ed71113e032f23706cc094cdecebe7fa5cd6455b78e1d2ea3c26d3acf7b0` |
| `arch/x86_64/vfs_guest_open_pio_user.inc.S` | VFS observer | 20319 | `325110888fe64afe8d73af6683ef2dd72c437981a99e717ce5985534ec69dab4` |
| `arch/x86_64/vfs_guest_open_replace.inc.S` | VFS transport | 2345 | `6770ee3f65d2fb95157b90806d1d51eabed427ed577ee873c3df466843cf8151` |
| `arch/x86_64/vfs_guest_open_replace_user.inc.S` | VFS observer | 11884 | `69f5ee2cc149b095442e70d792c3e76b16576e3e97db324c4832b029a150f702` |
| `arch/x86_64/vfs_guest_open_seek_user.inc.S` | VFS observer | 9763 | `64434724b694a6138bc8fd4e697b50ac43f1b652f01e399e8d97ce6b3fd34f4f` |
| `arch/x86_64/vfs_guest_open_truncate.inc.S` | VFS transport | 3023 | `5da9f36cf8de8f950f5bcf6d46c45532ea5a93c9ddf74ed7f5c95df8f1e2985b` |
| `arch/x86_64/vfs_guest_open_truncate_user.inc.S` | VFS observer | 10243 | `60e348dad888273cd268bfc474508ff4383c5b43ad01d6df9c4832bdbedbfbb6` |
| `arch/x86_64/vfs_guest_open_user.inc.S` | VFS observer | 13213 | `17d37e4c6c0ecafabd568a3e8c26c4c63ff9e37bffbf6c7cadf92efeae55fa88` |
| `arch/x86_64/vfs_guest_pio.inc.S` | VFS transport | 3990 | `b5172daf2f51e72122064295a03fd5e3167b8a7ea28eb9a64d6d3234e414691a` |
| `arch/x86_64/vfs_guest_pio_user.inc.S` | VFS observer | 4074 | `e984d017340d2ba16ce4992a1116d714a8dced727c9f423747b12122f017adcb` |

## Preserved local observations

The completed native builds and Linux comparisons are now preserved in
[the getrusage evidence record](../validation/task-getrusage-native-20261220/README.md).
Its member manifest and archive receipt retain the original absolute identities.
The completed cached campaigns and owned transport have their separate archives
and execution counts above; historical interrupted campaigns retain zero
complete-campaign credit.
