# Native HIA getrusage integration status

This is a scope snapshot for commit
`a97ddd07fa216aa7f40e1cb0aaee71d05e5fdd3a`, reviewed on December 20, 2026.
The mapped-copyout and captured-frame components are implemented. The default
kernel syscall98 route and complete Linux `getrusage` behavior remain open.

## Implemented component boundary

The ordinary mapped coordinator selects supplied SELF, reaped-CHILDREN or
THREAD accounting through the retained low32 selector, constructs a complete
144-byte x86-64 record, and copies it into one caller-admitted 4096-byte page.
The captured-frame composition obtains number, selector and destination from
the retained disk-runtime frame adapter. It publishes handled results only
through raw RAX. Valid-selector component `EINVAL` failures remain internal
dispositions; unsupported selectors can publish Linux `EINVAL`.

The frame source is 23,810 bytes at SHA256
`113313b75a573b0b6702bcdf02aa4ab82b53f48e76d7bf0d88a1c629633fdd8a`.
Its complete native graph has four objects, nine ABI records, six exports,
three external relocations and 3,008 metadata bytes. The adapter's original
body is retained with declared private function-name changes. Its RDI and RSI
mapping is raw72/raw80 to saved24/saved32.

See the [mapped-copyout contract](native-task-getrusage-mapped-copyout.md),
[frame contract](native-task-getrusage-frame.md), and their ABI records in
`compatibility/` for ownership, preservation and status details.

## Evidence at this review boundary

The executing-host Linux comparison passed 54 native mapper entries: 45
copyouts and nine selector refusals, using 21 actual host Linux calls. The
frame comparison passed 72 additional native entries: 51 copyouts, 11
published selector errors and ten unsupported-number dispositions. It reused
the saved Linux corpus and added zero Linux reference calls. Both comparison
reports have successful saved readback. These are ordinary host allocations
and supplied accounting records; they do not establish hardware frame capture
or scheduler accounting acquisition by HIA.

The separate 409-entry mapper campaign and 231-entry frame campaign were
running at this review boundary. Their planned totals are not accepted
execution counts until complete reports and independent saved readback pass.
Zero guest executions and zero pinned-Linux-baseline executions are claimed
by these component comparisons.

Remote Actions were read at 11:00:42 America/New_York
(16:00:42 UTC) on December 20, 2026:

| Run | Head | Observed state |
| --- | --- | --- |
| [Original mapper run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50645929022) | `e14bd3bbf1f55c57013f26119e466cf614da4cbe` | Queued; job has no started steps |
| [Frame run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50647177016) | `a97ddd07fa216aa7f40e1cb0aaee71d05e5fdd3a` | Queued; job has no started steps |
| [Updated mapper run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50647177117) | `a97ddd07fa216aa7f40e1cb0aaee71d05e5fdd3a` | Pending; no job returned |

No startup or build failure was visible because those jobs had not executed a
step. Queue state establishes neither a passing result nor a build failure.
This review canceled or retried no workflow.

## Remaining integration obligations

The runtime must supply authoritative coherent accounting for the actual
current task and its reaped children. It must also authenticate the stable
relationship between the writable page root and virtual base, serialize
ownership, and provide the frame context's private scratch lifetime.

Default syscall98 routing still needs an explicit integration that preserves
the distinction between handler disposition and published Linux RAX. The
resulting complete runtime image needs exact object/source binding and an
actual syscall-stack proof. The standalone exported-graph stack checks do not
prove that integrated call path.

Fresh guest qualification must then exercise the integrated default image,
including captured arguments, complete returned frames, copied records and
refusal preservation. General process and thread ownership, concurrent
mutation, faultable and cross-page usercopy, x32/compat behavior, and complete
Linux accounting semantics remain outside the ordinary component contract.

## Whole-rewrite ledger remains HOLD

The existing closure ledger still has 17 pending gates, 347 pending
source-family rows and 422 pending x86 syscall-table rows. Both
`inventory_complete` and `full_rewrite_complete` remain false. These are
mechanical ledger counts, not a completion percentage or an exhaustive list
of every remaining Linux behavior. Recording a bounded component as
`IN_PROGRESS` does not close its syscall obligation.

From the repository root, the exact checker invocation is:

```sh
python3 -I -S -B tools/check_closure.py --root .
```

The reviewed sparse checkout returned exit code 2 and JSON status `HOLD`, with
`mechanical_conditions_complete=false` and `independently_qualified=false`.
The pending source-family counts were arch 21, drivers 144, fs 76, net 66,
security 13, kernel 22 and mm 5. The candidate inventory reported no identity
problems and retained 41 non-HIA target paths.

This sparse checkout did not materialize the historical `validation/` archives
at the reported check. Consequently it reported 602 missing-or-empty
evidence-reference diagnostics; repeated
references are separate diagnostics. Those missing local archives prevent
complete evidence readback in this checkout. They are not evidence of newly
failed runtime executions. Archive-preserving full-checkout readback remains
necessary before drawing conclusions from the corresponding historical
receipts.

This status document and `compatibility/coverage.json` are outside the frozen
97-input mapped build and 107-input frame build closures. Updating this
document does not change either campaign's declared native inputs.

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
Its member manifest and archive receipt retain the original absolute identities
and distinguish completed reference observations from the running full campaigns.
