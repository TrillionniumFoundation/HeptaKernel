# Directory owner: owned getdents64 copyout perimeter

**Reviewable design; no perimeter implementation or qualification is claimed.**
Existing owner/native/saved evidence is separate. This review ran four host
getdents64 calls across two attempts, zero HIA compilations, zero HIA entries and
zero guest boots. It changes no default route, old object, lock or canonical ABI.

## Source boundary

Complete source identities accompany this report. Main inputs are the frozen
189105-byte src/ext2_dir_fd_owner.hepta (SHA256
28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700), its ABI,
src/ext2_dir_emit_batch.hepta, the snapshot ABI and resident dirent64 emitter;
the old disk_init_getcwd_owned_frame, usercopy planner and privileged transfer;
and their complete original contracts.

Linux readdir.c is locked to gregkh/linux
ea5adf2e9e933a41805de530979d773340ee0cc0 (v7.3.10), Git blob
f2288841337ad10eea121f64db86109aff1ca104, SHA256
6a0ecdcbd99e8ad8336ad73fa2f04d3d0b562eb929263e63131222343bea424f.
The ext2 dir.c lock uses torvalds/linux
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, Git blob
e17bbc7598c143b5562df91b4dfee7e845a6b096, SHA256
d7195316f38d2d7ad0c47f95bec609d097c12735fafc9d61302e1fc3dcd29144.
These are different source cohorts, not one relabeled release.

The syscall32 increment 8b1906cc419acf79ca8b49fe5234bf4c800e11f2 contributes
its ABI and locked x86 entry/header sources. Entry saves full orig_ax, then uses
movslq eax for dispatch; syscall_get_nr documents low32 significance. Only
normalized low32 217 selects this perimeter; preserve full raw RAX, x32 bit and
the original disk-runtime frame layout. Do not import task_pair's frame ordering.

The prior 40-input runtime-interface review is separately identified by Git blob
82b9e5c8930da3eda202166d5d6fd6a838fe268e and manifest
c59b7bf2f78d588f6e21f3d45a3e65aead7e0b7d. Its physical and stack conclusions
remain prerequisites, not newly executed evidence.

## Exact Linux publication order

filldir64 checks name before available count. After the record fits, its writes
occur in this order:

1. Current iterator offset to previous d_off; on the first entry, previous=current.
2. Current d_ino, 8 bytes.
3. Current d_reclen, 2 bytes.
4. Current d_type, 1 byte.
5. NUL at d_name+name_length.
6. Name body.

Only a fully completed sequence advances the returned record count. Padding is
not written. The scoped user-access envelope performs a numeric range check
covering previous/current records; it does not require padding to be mapped.

iterate_dir writes file->f_pos=ctx->pos after the iterator, including negative or
zero returns. getdents64 then independently patches the last completed d_off.
Patch success returns complete record bytes even after a later actor failure.
Patch failure returns EFAULT without undoing that already committed f_pos.

| Outcome | Cursor that must survive |
| --- | --- |
| First live record too large or name invalid | First live offset after any tombstones |
| User fault before first complete record | First attempted live offset |
| Complete prefix then user fault | Next attempted live offset |
| Resident positive batch | Actual coordinator cursor |
| EOF including trailing tombstones | Directory end |
| Mapper/structure/illegal-cursor rejection | Original cursor |
| Final d_off fault after complete records | Already committed iterator cursor |

Neither ret>0-only commit nor negative-return rollback implements this contract.

## Actual host controls

controls-r1 made one syscall, then failed its driver assumption that "." is the
first entry; this host returned "..". Its original exit-1 streams are retained.
controls-r2 discovers the actual first name and made three calls successfully:

| Case | Accessible prefix | count/reclen | Observed result |
| --- | ---: | ---: | --- |
| Discover | 4096 | 4096 | 48 bytes; first name ".." |
| Padding PROT_NONE | 22 | 24 | 24; all defined bytes written |
| NUL PROT_NONE | 21 | 24 | EFAULT; ino/reclen written, name bytes still 0xa5 |

Private pages were restored/unmapped and the private directory closed. Full
readable output and before/after positions are retained. Driver and pinned
readdir bytes were re-read unchanged. Host Linux6.18.64 is not the pinned release;
the host filesystem is not asserted ext2. These are real host counterexamples,
not HIA or pinned-kernel differential qualification. Across both attempts:
four host calls, zero HIA calls/compilations, zero guests.

## Three phase interfaces, six words each

Proposed new exports, not existing symbols:

| Symbol | Profile | Three roots |
| --- | --- | --- |
| native_ext2_dir_owned_begin | User-view | raw:mutbuf160, system:mutbuf122880, owner:mutbuf1336192 |
| native_ext2_dir_owned_enumerate | Disjoint | image:readbuf[actual extent], owner:mutbuf1336192, system:mutbuf122880 |
| native_ext2_dir_owned_copy | User-view | raw:mutbuf160, system:mutbuf122880, owner:mutbuf1336192 |

Each is exactly six scalar register words. The User-view object imports the
unchanged ordinary planner and allowed privileged native_disk_init_usercopy.
The Disjoint phase imports unchanged native_ext2_dir_fd_dispatch. No privileged
whitelist change is proposed. Object ABI/relocation counts await real compilation.

An explicit transport state machine calls these phases. Phase action and Linux
RAX result are different fields. Only final admitted publication changes raw RAX;
unknown actions/impossible state stop the isolated transport.

| System slice | Offset | Bytes |
| --- | ---: | ---: |
| Complete ordinary owners | 0 | 65600 |
| Original privileged transfer stage | 66016 | 4096 |
| HKUCQ001 request | 79448 | 64 |
| HKUCP001 plan | 79512 | 192 |
| Proposed exclusive authority backup | 81920 | 18560 |

The backup ends100480 and overlays old iovec-table/payload scratch only for an
exclusive217 phase with no live iovec loan, nested entry or other old-frame call.
It is transaction scratch, not a second active canonical owner. The old canonical
state at system70112 is inactive in this isolated directory fixture.

Original privileged roots stay in [0x100000,0x5df000), below bound kernel_end.
External owner+19200 cannot substitute for the old privileged stage. Pack each
field at system66016, set its admitted count, and run the original complete
planner and terminal. Every transfer retains CR3/mode/PTE/generation/segment
checks before its first write.

## Authority and phases

Owner authority is [128,18688): header64+typed rows512+canonical8992+mirror8992.
Back up all18560 bytes. Request, reply, stage and coordinator scratch are not
authority. The original owner preserves its unused416 bytes at [18784,19200);
a new versioned protocol may use that region, declaring every word for phase,
sequence, original request/FD/OFD/cursor, candidate result/cursor, completed bytes,
record and field index, replay expectation and fatal status. Require fresh zero
initialization or valid IDLE, reject reentry and sequence exhaustion. Do not
reuse old header reserved words. Exact layout is to be frozen before source work.

begin retains exact old raw-frame/process checks (disk CS/SS, flags, RCX/RIP,
R11/RFLAGS, and process ownership), captures the original request and backup.
The first enumerate invokes the real unchanged owner with original user count,
never the user-copy writable prefix. Therefore original FD/type/count, full
graph/mirror, mapper/structure/cursor and generation checks remain real.

Negative/zero result: preserve the actual result and actual committed cursor,
then finish without inspecting the user pointer. This preserves count0/EOF and
negative tombstone advancement/error precedence.

Positive result: save candidate result/cursor and restore the complete authority
backup before any user store. Retain private output/coordinator snapshot as
transaction scratch. The result is provisional under exclusive ownership.
The snapshot/mirror do not prove absence of all bypass/ABA histories; outer root
identity, stable image and exclusive lifecycle ownership remain prerequisites.

## Ordered field copying

For each record actually emitted by the first invocation:

- Obtain explicit name_length from its snapshot slot, never strlen; embedded NUL
  is preserved by the original emitter.
- Validate staged bounds, reclen, slot association and accumulated result before
  using them as counts/addresses. At most64 slots and4096 record bytes exist.
- First live offset comes from exactly retained edc_first_live on the validated
  linearized directory and original cursor. Later live offsets come from previous
  snapshot next_cookie. The staged next-cookie is not the first temporary offset.
- Check the previous/current numeric envelope with checked addition at this actor
  attempt. Do not preflight padding presence.
- Copy only the six ordered fields above. No alignment padding/private suffix
  reaches user memory; original owner-private staging survives stage repacking.

Each field uses direction1 in the old planner. An insufficient permitted prefix
does not complete a scalar or dirent. For scalar fields, do not call the terminal
with a shorter prefix and pretend the scalar succeeded. For a name body, a
permitted byte prefix can be copied and then treated as actor EFAULT; complete
record count advances only after every field finishes. The NUL attempt precedes
name body, so its failure writes no body bytes.

The terminal uses masked aligned32-bit physical-alias accesses, preserving
surrounding values inside the owned page. This is not Linux's exact unsafe_put_user
instruction sequence. Exact partial memory footprints for unaligned scalar faults
and name-body faults remain an explicit qualification gap. No general fault
recovery or complete Linux fault-byte equivalence is claimed.

## Replay commits the complete-record prefix

After copying, return NEED_ENUMERATE. The original owner runs again from the
restored authority with the same immutable image:

| Copy result | Replay capacity | Required observation |
| --- | ---: | --- |
| All candidate records complete | Original count | Identical positive result and cursor |
| User fault after K complete bytes, K>0 | K | Positive K, next attempted live cursor |
| User fault with no complete record | 0 | EINVAL, first valid live cursor |

The first positive probe proved that the first record is valid and fits; thus
the internal zero-capacity replay obtains the correct cursor. Its EINVAL is not
the user's result: preserve the copy fault as EFAULT. This is not pre-limiting
the initial user count to an accessible byte prefix.

Only the second call's finite generation/cursor commit survives; restoring the
first call's complete authority also restores its generation. Existing overflow
and unchanged-cursor rules remain unchanged. This owner-specific finite-generation
admission is a bounded profile property, not a Linux f_pos feature.

Snapshot next_cookie includes tombstones and filesystem offsets; never compute
the cursor by adding output reclen bytes. Verify actual replay result/cursor
against the first snapshot and completed record prefix. A disagreement after
user writes is a fatal protocol failure with preserved diagnostic state, not an
invisible rollback or fabricated success. At most two full owner/coordinator
calls occur for a positive candidate, not one per field. No speed claim is made.

## Final d_off and publication

After replay has actually committed the iterator cursor:

1. Zero complete records plus copy fault: return EFAULT with first-live cursor.
2. Nonempty prefix: independently write the committed cursor to last_record+8.
3. Final write success: return K complete bytes, including after a later actor fault.
4. Final user-address/prefix failure: return EFAULT and keep committed cursor.

Original negative/zero candidates make no user access. Only final admitted
publication changes raw RAX; retire the phase before architectural return.

Planner EINVAL/EIO and terminal EINVAL/EIO/EBUSY are not all user-pointer faults.
Malformed internal requests, stale ownership, bad CR3/mode or impossible copied
counts must stop the isolated transport. Unknown positive statuses are fatal.
After previous user stores, preserve those observable effects and diagnostics;
never convert internal refusal into successful bytes.

Under stable exclusive mappings, previously successful last-record fields may
make a natural final d_off fault unreachable. Keep the branch and distinguish
a separate refusal control from an actually reachable guest fault. Do not
fabricate a natural fault by silently violating the profile's mapping premise.

## New implementation scope and validation still required

Proposed new paths: src/ext2_dir_owned_enumeration.hepta,
src/ext2_dir_owned_copyout.hepta, tools/author_ext2_dir_owned_copyout.py,
compatibility/native-ext2-dir-owned-copyout-abi.json, and independent
support/reference/runner/fixture files. No existing owner or default image change.

The author must pin complete original files and fully invert every retained
admission/helper body and declared rename/call edit. New functions and every
changed source site must be enumerated. Original owner/coordinator/planner/terminal
remain exact separate providers.

Before qualification require actual two-pass compilation, whole object
ABI/relocation/provider binding, full source readback, independent full-state
oracle and actual CPL3/privileged transport with the original physical roots.
A host substitute for the terminal cannot establish that result.

Required cases include first/later bad names, too-short count, leading/intermediate
tombstones, EOF, embedded NUL, padding/suffix canaries, first/later record faults,
NUL-before-name order, committed cursor on negative/zero, generation exhaustion,
phase reuse, and unchanged raw arguments. Test unmapped padding and NUL at real
page edges, mapped-prefix/name-body cases and final-patch refusal with explicit
profile reachability. Preserve every failed attempt as such.

The new image also needs both final ELF text/metadata/relocations, complete
physical mapping and actual reachable-stack analysis. The earlier327 payload
pages/329 total pages remain a separate derived mapping candidate; this work
does not enlarge the old256-page default contract. The first target is an isolated
preopened-directory fixture with one canonical authority.

Pending signals, concurrent unmap, SMP, mutable images, arbitrary ext2, general
path-based directory opens and complete lifecycle adoption across old default
routes remain outside that first target. Exact Linux partial-fault memory
footprints and a common locked-kernel differential remain open, explicitly
separate from correct bounded owner cursor/record-prefix transactions.
