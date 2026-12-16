# Shared VM and usercopy frame consumers

Two inactive HIA modules connect the original frame transports to the existing
shared v2 providers. `native_disk_init_shared_vm_frame` routes masked syscall
numbers 9, 10 and 11 to the shared anonymous coordinator and number 12 to its
bounded brk coordinator. `native_disk_init_shared_usercopy_frame` uses that
route and the shared planner, including heap pathname addresses. Original v1
modules and the default runtime call graph remain intact.

| Entry | Mutable roots in order | Exact bytes | Result |
| --- | --- | --- | --- |
| Shared VM frame | Raw frame, legacy user page, system context | 160 / 4096 / 81920 | u32 |
| Shared usercopy frame | Raw frame, legacy user page, full usercopy context | 160 / 4096 / 122880 | u32 |

## VM dispatch

All five original `vf_*` helper bodies are preserved. The entry retains the
low-32-bit syscall number, process32 stop gate, saved register layout, argument
offsets and ordinary VFS delegation. After capture, it selects one existing
coordinator before creating the pool, claim and VM range loans. All loans end
before the complete u64 result is transported to raw-frame offset 112.

The owner regions remain VM `[0,40960)`, pool `[40960,53248)`, paging header
`[53248,53312)`, claim `[53312,65600)` and the original VFS regions above 65600.
Actual v2 publication, epochs, brk state and page books must come from the
matching initialization and ownership paths. Number 12 selects existing
bounded brk preparation; separate Linux data-limit, preflight and mlock
components are not yet composed into this route.

## Usercopy and heap pathname correction

The derivative changes its export to `native_disk_init_shared_usercopy_frame`,
its VM import to `native_disk_init_shared_vm_frame`, and its planner import to
`native_disk_init_shared_usercopy_plan`. Its only other source change extends
the first pathname-routing upper bound from `0x40008000` to `0x40048000`.

The old classifier excluded the whole heap before it could reach the planner.
The new candidate windows are `[0x40000000,0x40048000)` and the unchanged
`[0x40200000,0x40240000)`. The v2 planner still decides actual ownership, holes
and permissions. All five planner/transfer pairs retain their request64,
owner65600, plan192 and stage4096 roots. Requests remain HKUCQ001/version1;
the planner supplies HKUCP002/version2 and global epoch at plan offset 56.

The transfer's actual typed alias remains **`native_disk_init_usercopy`**.
The shared transfer source exports scalar `f0`, and its existing build contract
supplies that alias. A future link must resolve it uniquely to v2 source
`b75df0a3be69ccb9280223c124aa1c0f3d905843`, bound by ABI
`0168c43330fcfbc85fa1b75944c9b4693ed9899e`. The old v1 transfer shares the name
and parameter shape but has an incompatible ownership/plan contract. No new
shared-transfer symbol is invented by this source package.

## Derivation and evidence

The deterministic author binds eleven complete original source/ABI inputs.
Reversing the VM selector/provider split restores its complete original entry;
all five helper bodies remain byte-identical. Reversing the three usercopy
names and one literal restores all 170,186 original bytes. The existing
transfer import and all five transfer calls retain their names.

| Source | Functions | Blocks | Calls | Imports | Value instructions |
| --- | ---: | ---: | ---: | ---: | ---: |
| Shared VM frame | 6 | 42 | 73 | 3 | 307 |
| Shared usercopy frame | 28 | 232 | 411 | 19 | 2102 |

The author checks defined SSA uses, typed calls, block-edge arguments and
returns throughout both modules. This structural check does not replace the
compiler borrow/effect verifier or prove machine semantics.

```sh
python3 -I -S -B tools/author_disk_init_shared_frames.py \
  --source-root . --output /tmp/shared-frames-fresh
python3 -I -S -B tools/author_disk_init_shared_frames.py \
  --source-root . --check
```

The first command writes a fresh directory; the second compares every emitted
HIA, ABI and conditional source-proof byte. Both reread all original inputs
and invoke no HIA entry, compiler, linker, native library, prelink or guest.

Original-producer compilation, exact native import binding, complete caller
stack, real v2 boot production, init-task ownership and coherent mapping
lifetime remain separate gates. Physical zeroing, publication and usercopy
effects require qualification with original providers. Numeric process32 and
declared address fields do not authenticate a task or pin its MM. Default
activation remains off and full Linux acceptance remains HOLD.
