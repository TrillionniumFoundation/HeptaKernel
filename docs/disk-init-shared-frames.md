# Shared VM and usercopy frame source composition

Two inactive HIA sources connect the original frame transports to the frozen
shared v2 components. The VM source implements the existing public
`native_disk_init_vm_frame` role and contains the entire v2 coordinator in the
same object. The usercopy source exports
`native_disk_init_shared_usercopy_frame` and keeps its original typed call to
that stable VM-frame role. The original v1 files and the default runtime graph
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
changes: extend its export list with `native_disk_init_vm_frame`, and append
the ordinary `native_vfs_frame_bridge` import. All 64 coordinator function
bodies remain byte-identical. The author then appends the five original
`vf_*` helper bodies and the revised frame route. Removing that suffix and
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

This is a source declaration check, not a claim that those compilers have
accepted the new complete modules.

## Public roots and dispatch

| Public entry | Root types and exact payload bytes | Result |
| --- | --- | --- |
| `native_disk_init_vm_frame` | mutbuf160 / mutbuf4096 / mutbuf81920 | u32 |
| Three retained shared coordinator exports | readbuf12288 / readbuf12288 / mutbuf40960 | u64 |
| `native_disk_init_shared_usercopy_frame` | mutbuf160 / mutbuf4096 / mutbuf122880 | u32 |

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

The usercopy derivative changes only two symbol names: its own export becomes
`native_disk_init_shared_usercopy_frame`, and its ordinary planner import
becomes `native_disk_init_shared_usercopy_plan`. Its VM-frame import and call
retain the original `native_disk_init_vm_frame` name. One pathname-routing
upper bound changes from `0x40008000` to `0x40048000`.

The old classifier excluded the heap before reaching the planner. The new
candidate windows are `[0x40000000,0x40048000)` and the unchanged
`[0x40200000,0x40240000)`. The v2 planner still decides actual ownership,
holes and permissions. Reversing the two symbol mappings and that one
literal restores all 170,186 bytes of the original usercopy source.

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

The deterministic author binds eighteen complete original component,
profile and lock inputs. Its output preserves all 64 coordinator bodies and
five frame helpers, and checks complete inverses for the coordinator source,
VM route and original usercopy module.

| Source | Bytes | Functions | Blocks | Source calls | Imports | Value instructions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Composed VM frame | 219429 | 70 | 282 | 594 | 11 | 2813 |
| Shared usercopy frame | 170242 | 28 | 232 | 411 | 19 | 2102 |

| Expected metadata | Exports | Imports | Records | Section bytes | External CALL relocations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `.hia.vabi`, HIAVMW01, contract 3 | 4 | 11 | 15 | 4832 | 19 |
| `.hia.uabi`, HIAUVW01, contract 4 | 1 | 19 | 20 | 6432 | 35 |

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
