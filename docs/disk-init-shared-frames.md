# Shared VM and usercopy frame source composition

Two inactive HIA sources connect the original frame transports to the frozen
shared v2 components. The VM source implements the existing public
`native_disk_init_vm_frame` role and contains the entire v2 coordinator in the
same object. It also implements the existing `native_disk_init_anon_init`
initializer role as one local call to that frozen shared initializer.
The usercopy source exports its implementation as
`native_disk_init_shared_usercopy_frame` and supplies the original
`native_disk_init_usercopy_frame` role through one local forwarding function.
It retains the original typed call to the stable VM-frame role. The original v1 files and the default runtime graph
remain unchanged.

This package has source derivation and structural evidence. It has not been
compiled, linked or entered, and does not activate a runtime path.

## Existing profile contract and complete composition

The released VM profile permits exactly the privileged imports
`native_disk_init_anon_publish` and `native_disk_init_anon_zero`. It does not
permit an external privileged import of the shared coordinator's anonymous or
brk entry. The earlier separate-import frame candidate therefore had a
deterministic source-admission mismatch. That candidate and its static review
are preserved; this observation is not presented as a new compiler execution.

The current source starts with all 194,048 bytes of the frozen coordinator
`6b55d9d7baa7cb4a9b60c09351446335a36e4700`, subject only to two declaration
changes: extend its export list with `native_disk_init_vm_frame` and
`native_disk_init_anon_init`, and append
the ordinary `native_vfs_frame_bridge` import. All 64 coordinator function
bodies remain byte-identical. The author then appends the five original
`vf_*` helper bodies, the revised frame route and the five-line initializer
wrapper. Removing that suffix and
reversing the two declaration changes recovers the complete coordinator
source byte-for-byte, including its original ten imports and three exports.

The shared anonymous and brk dispatch calls are consequently local calls.
The only external privileged VM imports remain the two original terminal
roles with their exact original view types, u64 return, and effect mask 30.
No allowlist, compiler, effect declaration or released lock is changed.

The released user-view profile admits the existing VM-frame role as
`mutbuf, mutbuf, mutbuf -> u32`, effect mask 30. Its original qualification
function, `tests/test_hia_user_views.py:terminal_source_binding`, explicitly
leaves actual terminal bodies to separate runtime binding and does not claim
physical ownership from compiler acceptance. The new source implements that
same role using the complete v2 coordinator. A matching name and signature
alone do not qualify the replacement body: its precise source, object and
linked graph must be checked separately.

The author pins both original overlay and contract-observer sources, that
original qualification function's complete file, and the released compiler
locks. It compares the generated declarations with the fixed exact import
tables. The expected producer bytes remain:

| Profile | Compiler bytes | SHA256 |
| --- | ---: | --- |
| VM views | 885855 | `e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b` |
| User views | 885245 | `8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a` |
| Retained anoncall caller | 880186 | `73196576952764fbe49bc92a97fd451590a05608049008692fbf4260d739d594` |

This is a source declaration check, not a claim that those compilers have
accepted the new complete modules.

## Stable initializer role and the unchanged caller

The released anoncall profile admits only
`native_disk_init_anon_init(readbuf,readbuf,mutbuf)->u64`, with effects mask30
and six machine words. Its original overlay, contract observer, qualifier and
release lock are fixed inputs. Both the qualifier and lock explicitly state
`actual_terminal_bodies_bound_here:false` and `runtime_binding_required:true`.
The profile establishes the exact transport role; the actual provider body
and physical behavior require a separate runtime binding.

The new public initializer implements that same role. It passes all three
views, in their original order, to the complete same-object
`native_disk_init_shared_anon_init` and returns its full u64 result. It adds
no root read, root write, extra gate, status remapping, caller credential or
privileged import. The original v2 initializer remains byte-identical.

The original 5,244-byte `disk_init_anon_start.hepta` is also a fixed input.
All three of its functions have been read and structurally inventoried. Its
only pre-entry gates compare the two root lengths with65600 and16. On shape
refusal it returns u64(-22) before writing anything. Otherwise it reads the
old counter at observation0, increments it modulo2^64, publishes that count,
and borrows exactly these three sibling views:

| Provider argument | Owner-root offset | Length | Borrow |
| --- | ---: | ---: | --- |
| pool | 40960 | 12288 | read |
| retained claim | 53312 | 12288 | read |
| VM context | 0 | 40960 | mutable |

The caller then invokes the stable initializer, ends context, claim and pool
loans, writes the full returned u64 at observation8 and returns the same
value. The old status word remains until the provider returns. The 16-byte
observation is an external, disjoint count/status record; it is not a phase
record. The caller does not inspect a configuration magic/version and does
not contain a v1 gate. It therefore does not need a source modification to
transport a seeded v2 owner envelope. This is source compatibility, not an
observation that an existing compiled caller was linked or entered here.

The frozen seed changes exactly `[0,16)`, `[184,248)` and `[1168,1208)` of
the65600-byte owner root. All changes lie inside the existing mutable
context. It preserves official PMM metadata4096..8192, pool, paging header,
retained claim, publication128, brk64, both live books and both anonymous
tables. Thus it does not conflict with the caller's read-only roots or the
shared initializer's initial-empty gates. Numeric configuration addresses
still do not prove the actual physical root addresses or their ownership.

The original boot order is memory admission/claim, paging publication and
CR3 reload, fetch/ELF prepare, page construction, loader-alias retirement,
anonymous initialization, user stack construction and context construction.
A future source integration must place the seed after successful alias
retirement and guard its result before calling the original anon_start.
The seed must receive the same immutable `elf_file` prefix selected by the
actual file size at `runtime_state+160`, and a separately supplied admitted
absolute address ceiling. The prefix's capacity and the byte ceiling are
not process resource limits or authenticated policy. No boot call is added
by this source revision.

After the seed, the unchanged shared initializer stages official PMM metadata
and both generation1 books. It runs the original brk initializer into private
state1216, validates the whole staged5184-byte combined owner union against
the original pool and retained claim, and performs the existing real initial
publication call. Only its full-u64 zero result selects the official commit:
5184 bytes are copied to4096 and the prepared brk64 to752, then v2 publication
records global epoch1 and heap_live0. The six original physical claims and
both64-slot books still share the unchanged physical capacity. Seed0 is
configuration preparation; it is not publication or initializer success.
Private work can change on a later initializer refusal, and this revision
does not add outer zeroing, rollback or a new retry protocol.

The original `disk_init_anon_start_build_support.py` binds a different v1
provider source hash, ten VM metadata records and eleven relocations. It is
preserved as a fixed input and must not be reused as qualification of this
v2 provider. A new binder must retain the complete original caller object,
its two contract5 records and single call relocation, and separately bind
the unique new contract3 initializer export, all sixteen new provider
records, whole provider text, declared calls and full dependency graph.
Source name/signature agreement alone cannot satisfy that obligation.

The reviewed four-export source remains preserved as blob
`203fcd1f32bc790982aa93789e1be76cd9e20812`, with independent review
`970c85e53b12ae4c50454f17ff2a3dde1388fb1a`. Removing the sole new wrapper and
export recovers every one of its219429 bytes. All70 earlier function bodies
are unchanged. That initializer revision preserved the 170242-byte usercopy
source. The later usercopy-role extension below preserves the complete
five-export VM source `975bce3a9f52088cfe7e2e9dbd2a0ec1503813f3`.

## Stable usercopy role and unchanged assembly caller

The original boot assembly calls `native_disk_init_usercopy_frame` once.
Its complete argument setup and immediate guards are fixed inputs: RDI/RSI
carry the captured 160-byte frame, RDX/RCX the 4096-byte copy stage, and
R8/R9 the 122880-byte system context. It consumes the outer u32 result in
EAX: 16 selects process exit, zero continues, and other values select the
original fatal-status path.

The preceding shared source only exported its implementation name. It could
not satisfy this unchanged caller by itself. The new five-line HIA wrapper
exports the original public role, forwards the same three mutable views in
the same order to the local shared implementation, and returns the same u32
control result. It adds no root access, argument transformation, status
mapping, admission gate, external import or privileged role. The actual
syscall result remains the full u64 at raw-frame offset 112, written by the
unchanged implementation. The wrapper does not narrow that saved value.

Both exports have parameter IDs `[7,7,7]`, result ID 3 and effects 30.
All 28 preceding function bodies and all 35 external call sites remain
unchanged. Removing the wrapper and added export recovers every byte of
`bae4a9d44c89b20ffa9851e30ee228e59d11bce2`. The entire five-export VM source
is unchanged. The author checks the exact assembly argument/guard span and
the unique original call occurrence.

The assembly source and callback observer are unchanged. Source agreement
does not bind an actual call instruction or activate the route. A later
binder must select this module as the unique owner of both exports, exclude
the old v1 usercopy frame object, retain complete caller/callee text and
relocations, and include the additional local call in the full stack bound.

## Public roots and dispatch

| Public entry | Root types and exact payload bytes | Result |
| --- | --- | --- |
| `native_disk_init_vm_frame` | mutbuf160 / mutbuf4096 / mutbuf81920 | u32 |
| Three retained shared coordinator exports | readbuf12288 / readbuf12288 / mutbuf40960 | u64 |
| `native_disk_init_anon_init` | readbuf12288 / readbuf12288 / mutbuf40960 | u64 |
| Shared and stable usercopy frame exports | mutbuf160 / mutbuf4096 / mutbuf122880 | u32 |

Every public record has six register words. This foreign ABI constraint is
not incorrectly imposed on private HIA functions: the unchanged usercopy
source already contains two private four-parameter helpers whose views
would expand to seven words at a foreign boundary. They remain internal,
with their original source signatures and calls.

The frame retains the low-32-bit syscall number, process32 stop gate, saved
register layout, argument offsets and ordinary VFS delegation. Masked
numbers 9, 10 and 11 select the existing shared anonymous entry; number 12
selects its existing bounded brk entry. After capture, the route chooses one
local coordinator entry, creates the same pool, claim and VM range loans,
and ends those loans before transporting the full u64 result to raw-frame
offset 112. The selector and duplicated dispatch block are reversed during
authoring to recover every byte of the original VM route.

Owner regions remain VM `[0,40960)`, pool `[40960,53248)`, paging header
`[53248,53312)`, claim `[53312,65600)` and the original VFS regions above
65600. V2 publication, generations, brk state and both page books must come
from a separately qualified initialization and ownership path. A pre-init
seed returning zero only prepares its configuration; it does not establish
successful initialization or live publication.

Number 12 reaches the previously authored bounded brk coordinator. Separate
Linux data-limit, early preflight, mmap and mlock components are not yet
composed into this dispatch, and no new general Linux brk claim follows.

## Usercopy and heap pathname routing

The underlying usercopy derivative changes two symbol names: its implementation becomes
`native_disk_init_shared_usercopy_frame`, and its ordinary planner import
becomes `native_disk_init_shared_usercopy_plan`. Its VM-frame import and call
retain the original `native_disk_init_vm_frame` name. One pathname-routing
upper bound changes from `0x40008000` to `0x40048000`.

The old classifier excluded the heap before reaching the planner. The new
candidate windows are `[0x40000000,0x40048000)` and the unchanged
`[0x40200000,0x40240000)`. The v2 planner still decides actual ownership,
holes and permissions. After removing the stable wrapper/export, reversing
the two implementation symbol mappings and that one literal restores all
170,186 bytes of the original usercopy source.

All five planner/transfer pairs retain request64, owner65600, plan192 and
stage4096 roots. Requests remain HKUCQ001/version1; the matching planner
produces HKUCP002/version2 and the global mapping epoch at plan offset 56.
Its transfer import remains `native_disk_init_usercopy`, including all five
typed call sites. The frozen shared transfer source exports scalar `f0`;
its existing binding contract supplies the typed alias. The v2 body is
`b75df0a3be69ccb9280223c124aa1c0f3d905843`, bound by ABI
`0168c43330fcfbc85fa1b75944c9b4693ed9899e`.

## Required unique provider graph

The new ABI requires one definition of each public role, backed by the
declared source identity and subsequently verified object and linked text.

* The stable `native_disk_init_vm_frame` import must bind to the new composed
  source. The original v1 frame has the same public name and is incompatible
  with this v2 context; it must not be linked into this graph.
* All three shared coordinator exports already belong to the composed VM
  source. Its standalone coordinator object must not be added a second time.
* The retained anoncall caller's stable initializer import must resolve to
  this exact v2 wrapper. The original v1 provider with the same name is not
  compatible with the seeded v2 configuration and must be excluded.
* Both usercopy frame exports must bind to this one v2 module. The old v1
  usercopy frame object shares the stable name and must be excluded.
* The usercopy transfer alias must bind uniquely to the frozen v2 transfer.
  The old v1 transfer shares its name and parameter shape but not the v2
  ownership, global-epoch and plan contract.
* The ordinary shared planner has its own frozen v2 identity. Existing VFS
  provider bodies and vector logic are retained; that lineage does not
  establish qualification of this new complete provider graph.

These are explicit future link obligations. Source authoring cannot certify
the unique providers of an image that has not been built. No unknown
privileged function is made acceptable by merely renaming its import.

## Source and expected metadata inventory

The deterministic author binds twenty-eight complete component, profile,
lock, caller, old-binder, seed and boot inputs. Its output preserves all64
coordinator bodies and five frame helpers, checks complete inverses for the
coordinator source, VM route and original usercopy module, and recovers the
entire preceding four-export VM source after removing the initializer
extension. It also recovers the preceding shared usercopy source after
removing the stable-role wrapper/export and checks the original assembly
call setup and return guards.

| Source | Bytes | Functions | Blocks | Source calls | Imports | Value instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Composed VM frame and initializer | 219748 | 71 | 283 | 595 | 11 | 2814 |
| Shared usercopy frame with stable role | 170566 | 29 | 233 | 412 | 19 | 2103 |

| Expected metadata | Exports | Imports | Records | Section bytes | External CALL relocations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `.hia.vabi`, HIAVMW01, contract 3 | 5 | 11 | 16 | 5152 | 19 |
| `.hia.uabi`, HIAUVW01, contract 4 | 2 | 19 | 21 | 6752 | 35 |

These metadata counts are derived from the complete source declarations and
call targets. No native object has been observed for these new sources. The
ABI records every expected import/export signature and external call count;
source declaration order is recorded without pretending to have observed
the compiler's emitted record order.

The author checks nonblank canonical LF source, unique function and block
names, defined block-local SSA uses, typed calls and returns, reachable
block-edge argument shapes, direct effect inclusion, and public import and
export word counts. This is not the compiler borrow verifier, a machine
semantics proof or a physical-effects qualification.

```sh
python3 -I -S -B tools/author_disk_init_shared_frames.py \
  --source-root . --output /tmp/shared-frames-fresh
python3 -I -S -B tools/author_disk_init_shared_frames.py \
  --source-root . --check
```

The first command writes a fresh output directory. After placing those
generated source/ABI/proof files beside the pinned inputs, the second
compares all generated bytes. Both reread every pinned input and invoke no
HIA entry, compiler, linker, native library, prelink entry or guest.

Original-producer compilation, complete object and relocation binding,
each actual provider, enclosing caller stack, real v2 boot production,
init-task ownership and coherent mapping lifetime remain separate gates.
Physical zeroing, publication, usercopy and fault recovery are not exercised
here. Numeric process32 and declared address fields do not authenticate a
task or pin its MM. Default activation remains off, and full Linux
acceptance remains **HOLD**.
