# Private candidate ELF materialization for default exec

## Boundary

`src/disk_init_exec_image_plan.hepta` connects an already selected canonical
regular-file candidate to a private FD transaction and the default runtime's
existing ELF admission, layout and five-page materialization owners. It does
not publish a live process or route syscall 59.

The preceding FD-plan component already validates the complete descriptor/OFD
graph, executable pin, candidate and executable epochs, ETXTBSY and affected
generation headroom. Its unchanged full object and original FD-close provider
are reused here. The existing ELF metadata, fixed-layout, combined page-plan
coordinator and page-fill objects are likewise retained whole.

No argv/envp scanner is added. The existing richer vector algorithm is inside
the privileged `vfs_exec_image.f0` owner and reads its captured page through
raw scalar helpers. Its user ranges, auxiliary addresses and physical publisher
differ from the default runtime. This component leaves that integration as a
separate boundary rather than treating the old privileged export as an ordinary
borrowed-view import.

## Bounded candidate and existing virtual layout

The immutable input is exactly 9072 bytes:

| Range | Meaning |
| --- | --- |
| 0..48 | Original FD-plan request: version, full syscall 59, expected exec epoch, candidate inode, candidate inode epoch, reserved |
| 48..9072 | Complete current 9024-byte canonical snapshot |

Candidates are inode 1 or 2 under the existing canonical contract. After the
original FD preflight succeeds, the selected file size must be exactly 4096.
Every byte of that file is copied into the private envelope. The whole
canonical root, including both complete inode extents, remains part of
freshness validation.

The exact-size restriction follows the current provider composition. A
canonical inode contains at most 4096 file bytes; the unchanged default layout
requires its second PT_LOAD file offset to be 4096; complete ELF admission
requires that offset to be within the file. Therefore this first subset has
a 4096-byte ELF file, a code file-backed extent from 176 through 4096 bytes,
and zero file bytes in the second segment. Its four data pages are all BSS.

| Materialized region | User virtual address | Private bytes |
| --- | --- | ---: |
| Code | `0x40000000` | 4096 |
| Data/BSS | `0x40004000..0x40008000` | 16384 |
| Future initial stack | `0x40002000` | Not built here |

The original metadata provider checks general ELF validity and executable
entry coverage. The original layout provider binds ET_EXEC, both complete
program headers, the default addresses and permissions, and
`AT_PHDR = 0x40000040`. The existing five-page coordinator performs all
planning before page writes and uses the unchanged fill provider. No new
general ELF parser or page projection algorithm is introduced.

Supporting a larger ext2-backed candidate requires a separate immutable file
source and identity contract; it is outside this canonical 4096-byte subset.

## Private plan

The mutable plan is exactly 43752 bytes, with no unaccounted tail:

| Offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 128 | Outer header and four complete provider diagnostics |
| 128 | 18384 | Complete original FD transaction |
| 18512 | 32 | Original ELF metadata |
| 18544 | 40 | Original fixed-layout stack request |
| 18584 | 64 | Original metadata scratch |
| 18648 | 4136 | Forty-byte page-plan scratch plus all 4096 ELF bytes |
| 22784 | 20480 | Private code page and four private data pages |
| 43264 | 488 | Complete original page coordinator work/receipts |

Header words are READY, version, input size, plan size, candidate inode,
candidate epoch, exec epoch, file size, entry, virtual PHDR, stack base, FD
status, metadata status, layout status, pages status and reserved zero.
READY is `0x31474d4958454b48`. It means only that this private plan completed.

All original FD bytes remain present, including the request and canonical
snapshots, staged FD/OFD graph, next-epoch hint and complete ordered release
packet. The outer plan does not increment the live executable pin or publish
those staged descriptors.

## Prepare and failure effects

`native_disk_init_exec_image_plan(input:readbuf, plan:mutbuf) -> u64`
uses four machine argument words. Exact root shapes are checked before any
payload read or write.

After shapes pass, preparation clears the entire private plan, calls the
unchanged FD-plan owner, checks the candidate file size and copies its entire
extent, then calls metadata, layout and pages in that order. It publishes the
bound outer header only after every stage succeeds and writes READY last.

This differs deliberately from the inner FD component's standalone private
reuse rule: every shape-valid outer prepare starts a new private plan. An
outer semantic refusal therefore preserves the input but may replace all
previous private plan bytes. No live mutable root is accepted.

| Refusal | Return | Private effects |
| --- | --- | --- |
| Invalid root shape | -EINVAL | All roots unchanged |
| Original FD preflight/provider refusal | Complete original u64 result | Cleared outer plan plus exact inner private effects and diagnostic |
| Admitted candidate size other than 4096 | -ENOEXEC | Complete private FD plan may exist; no candidate materialization |
| Original metadata or layout refusal | -ENOEXEC | Earlier private results and complete raw u32 diagnostic retained |
| Original page coordinator refusal | -EIO | Earlier private results and the provider's exact partial effects retained |

A file size above 4096 already violates the original canonical contract and
is refused by the FD owner before the later exact-size check. No refusal
path publishes outer READY. Earlier private provider writes are not rolled
back, and their status words retain complete width. A nonzero u32 diagnostic
is never truncated to a byte or interpreted as signed before storage.

## Full recomputation and freshness

`native_disk_init_exec_image_plan_validate(input:readbuf,
plan:readbuf, workspace:mutbuf) -> u64` uses six machine argument words.
The workspace is a separate, fully allocated 43752-byte private root.

Validation first checks all three shapes and the fixed READY/header/status
words. It then compares every one of the 9072 current input bytes with the
contiguous original request and canonical snapshot stored at plan offset 192.
Any mismatch returns -EAGAIN before writing the workspace. This covers old
and candidate inode content/epochs, executable pin, every FD/OFD field and
all otherwise preserved canonical bytes.

With freshness established, validation calls the same prepare export into
the independent workspace. All original providers run again. It compares
every one of the 43752 plan bytes against that reconstruction, including all
candidate bytes, metadata, private pages, FD generations, release packets,
diagnostics, scratch and padding. Recompute refusal or any mismatch returns
-EIO. Successful recomputation can leave a complete READY workspace even
when the supplied plan is rejected; the input and supplied plan remain
read-only throughout.

Validation is neither a lock nor a commit. The future real owner must hold
exclusive ownership from fresh canonical capture through actual final
publication, and must keep these private roots disjoint from all live image,
mapping and active stack roots. The NONBLOCK sidecar is outside the canonical
input and is not covered by its freshness claim. A future commit must remain
inside the complete NONBLOCK begin/end interval and preserve its lifecycle
rules.

## Ordinary graph and measured source checkpoint

The closed ordinary graph contains seven objects, sixteen ABI records and
ten import relocations under the unchanged capacity-24 gate. The new object
has two exports and four import call sites; all six provider objects are
retained whole. Literal disjoint borrowed regions end before parent access.

The first native source diagnostic reproduced all seven objects twice and
passed the original graph gate. The new source SHA-256 is
`63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b`.

| Export | Full native bound | With CALL return | 3x + 4096 |
| --- | ---: | ---: | ---: |
| Prepare | 13880 | 13888 | 45760 |
| Validate, including full recomputation | 15176 | 15184 | 49648 |

Both fit the unchanged 65536-byte standalone policy. This initial measurement
is not a complete component qualification or a full runtime callback proof.
At this checkpoint, new component entry calls and guest executions are zero;
the strict builder and independent normal-return host campaign remain pending.

## Remaining process boundary

Filename resolution and safe user capture, argv/envp admission and initial
stack bytes, PMM claims/reclaim, shadow mappings and TLB publication, final
FD/OFD and executable-pin commit, real return-frame selection and syscall-59
routing are not implemented here.

The existing return-frame constructor's selectors 0x43/0x3b match the default
runtime, but consuming a newly prepared frame still requires exact ownership
and final-image binding. The existing boot-only six-page claim/paging owner
does not establish atomic replacement of an active process. No success in
this ordinary component is reported as program A having become program B.
Full Linux acceptance remains HOLD.
