# Exec private-prepare continuation v1

This ordinary HIA component closes the return-value gap between the existing
owned pathname/private prepare graph and the real syscall callback. It does not
publish a new process image. A prepare result of zero means a private READY
packet exists; it does not mean that `execve` has completed.

## Why the callback needs a continuation

The retained runtime105 callback calls `native_disk_init_usercopy_frame`, then
passes its bridge status to `native_disk_init_callback_dispatch`. That dispatch
uses action 0 to finish the original captured frame, action 16 for process exit,
and propagates other values. Sending the new prepare provider's zero directly
through this path would finish the old syscall frame without committing exec.
Sending its negative status directly would also skip the normal errno writeback.

`native_disk_init_exec_prepare_continue_v1` accepts the fresh full-width return
from the immediately preceding `native_disk_init_exec_path_prepare_v1` call. It
writes an error to the captured RAX and returns action 0, or leaves a valid READY
frame unchanged and returns distinct action 32. The assembly caller must handle
32 in an explicit prepare-only continuation before the old callback dispatch.
There is no return-to-user success path for READY in this component.

## ABI and caller preconditions

The public signature is `(status:u64, raw:mutbuf, workspace:readbuf) -> u64` with
read, write and trap effects. Its five x86-64 register words are:

| Register | Value |
| --- | --- |
| RDI | Current prepare return, all 64 bits |
| RSI | Stable captured raw-frame address |
| RDX | 160 |
| RCX | Private workspace address |
| R8 | 522800 |

The ordinary ABI metadata has `kind=2`, parameters `[1,7,6]`, result `1`, effects
`14`, contract `1`, five register words and zero imported calls. The object has
one public export and no undefined symbols.

The caller owns the raw frame and private workspace and keeps them valid,
nonoverlapping and exclusively accessible across prepare and continuation. It
supplies the status from that same immediately preceding prepare call, with no
intervening callback, workspace writer or changed system-context lifetime. The
normal full prepare provider has already validated its complete packet and
bindings. A synthetic READY-shaped buffer alone does not establish that fact.

| Input | Returned action | Writes |
| --- | --- | --- |
| Wrong raw or workspace length | `u64(-22)` | None |
| Captured syscall low 32 bits are not 59 | `u64(-71)` | None |
| Current status has its high bit set | 0 | Exact eight status bytes to raw RAX at offset 112 |
| Current status is positive and nonzero | `u64(-71)` | None |
| Current status is zero and READY checks pass | 32, PREPARED_ONLY | None |
| Current status is zero and READY checks fail | `u64(-71)` | None |

Shape and syscall checks precede classification. The negative-status path does
not inspect workspace contents. A stale READY packet therefore cannot override
the current error. Both negative helper actions are protocol/shape failures,
not completed syscall results; the caller must fail closed without treating
their unchanged frame as a normal errno completion.

For zero, the continuation checks these little-endian READY words:

| Workspace offset | Expected u64 |
| --- | --- |
| 123040 | 3544385972157827912 |
| 131912 | 3544385972409486152 |
| 132096 | 3544421156914547528 |

It then compares all 160 raw bytes with both the workspace capture at offset 0
and the compact packet's before-frame at offset 522176. These checks establish
this continuation's local shape and unchanged-frame contract. They are not a
complete packet admission check, a replay defense, or authorization to commit.

## Reproducible component build and native test

Run from the repository with the original qualified disjoint compiler profile:

```sh
python3 -I -S -B tools/build_disk_init_exec_prepare_continue_v1.py \
  --compiler-dir /absolute/qualified/profiles/disjoint \
  --output /absolute/fresh-exec-continue/build
python3 -I -S -B tests/test_disk_init_exec_prepare_continue_v1.py \
  --library /absolute/fresh-exec-continue/build/exec-prepare-continue.so \
  --output /absolute/fresh-exec-continue/native
```

The Make fragment exposes `native-disk-init-exec-prepare-continue-v1` with
`HIA_EXEC_CONTINUE_COMPILER_DIR` and `HIA_EXEC_CONTINUE_OUTPUT`. The optional
`HIA_EXEC_CONTINUE_CALLBACK_LIBRARY` passes `--callback-library` to the test. With
that option, action 0 is also executed through the supplied real callback
dispatch. Without it, the report records zero callback calls.

For an isolated component checkout, `--qualification-root` points to the
unchanged repository containing the original full compiler validator.
`--source` allows an explicitly recorded alternative HIA input, including the
negative implementation controls. Neither option removes original compiler
qualification. Both Python entry points reject optimized Python before creating
an output directory.

The builder invokes the unchanged `bootstrap_hia_link_disjoint.validate_compiler`
before and after compilation, freezes the validation inputs and the actual
`compile.stdin.hepta` bytes, compiles twice with an empty PATH, checks complete
object equality and the original ABI reader's result, then requires no undefined
symbols. It links with `--no-undefined`, checks both object and library public
exports, and reads back both `.text` sections for byte equality. Every command
retains argv, timeout/exit status and stdout/stderr. Reports distinguish started
compiler invocations from a command that failed to launch.

The native test runs a bounded subprocess and calls real compiled code on owned
guarded buffers. READY fixtures are explicitly synthetic. It checks full-width
status, all raw bytes, all workspace bytes, guard bytes, shape failures, every
byte of the three READY words, both complete raw snapshots, low-32 syscall
selection, and repeated workspace use. Calls are counted immediately after an
actual native return; abnormal termination without a complete worker result
does not infer a successful-call count.

## Observed component evidence

The frozen correct source is 6736 bytes, SHA256
`f6d8f1b3e782f53c2f1ac4f89296d5c079bc76ca47d4c30b726f8629ee1e9cb0`.
The builder is SHA256
`87c2bbc1f828da2a3d600136fef43b4804411ac2f01d3b80b15d410c29abd62e`;
the native test is SHA256
`4efa37f20bceba2a5ffe79906c2f46a7f6c9381bdb647ddea786fd8406061b31`.

The actual correct build completed two HIA compiler invocations and produced:

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| Object | 6296 | `4f39bb091922980b06a27350502050a22661e269c1cc6fab6dd36eca3f5fe554` |
| Shared library | 17656 | `0a6ef0c6615133fe6d586596f3fb6fdc9d1c7fe1c9cd7602914560ace7353157` |
| Equal object/library `.text` | 5177 | `f49bc31f27a1372c78bffc8fb7b11da1a7ce34d55bfe679dcbda8726c83ace9e` |

The actual native run passed 404 continuation calls and 23 retained callback
dispatch calls, 427 total. The two existing callback objects were copied
byte-for-byte from the retained runtime105 build and linked with that build's
exact original linker in its pinned Docker image. They were not recompiled.
Their errno completion was checked through all 512 runtime-record bytes,
including full-width return value, phase, wrapped completion count and frame
address. The retained callback library is 18376 bytes, SHA256
`f977873f8c21d06d7cdda786f3760ccc0e0065db975a9f5eb10a57b47d3e7880`.

Two actual wrong implementations were separately compiled twice, linked and
executed with the same frozen native driver:

| Wrong implementation | Actual rejection | Known calls before rejection |
| --- | --- | ---: |
| READY returns action 0 | `ready-holds-original-frame`, observed 0 versus 32 | 28 continuation + 22 callback |
| errno narrowed to u32 before writing | `errno-poison-0`, full-width raw-byte mismatch | 1 continuation + 0 callback |

The component campaign therefore contains six actual HIA compiler invocations,
the 427 successful native calls, and the two separately rejected controls. No
compiler failure or source revision was needed for the correct source. The
controls' assertion failures and complete available streams are preserved;
they are not counted as successful native executions.

## Runtime105 integration boundary

A separate read-only audit verified all 105 retained native-object hashes and
all 18 private-prepare object hashes. Seven objects overlap and are exactly
byte-identical, including eight exported symbols; the other eleven objects add
fifteen exports without collision. Reusing the identical seven gives 116 HIA
objects; this continuation makes a prospective 117-object candidate. That
arithmetic is not a claim that this component build links or executes the whole
candidate.

The original observer's only reference to `native_disk_init_usercopy_frame` is
the call at `.text.boot+0x4d8`, with `R_X86_64_PLT32` relocation at `0x4d9` and addend
`-4`. The next instruction is `bridge_call_return` at `0x4dd`. The original
observer object is 166072 bytes, SHA256
`18182c5f1b5be58e90c714922a3a37f0b8a3207867c993678cebe8e96774fb9b`.
A caller candidate can redirect that single target to an independent stub,
tail-jump to the original bridge for non-59 syscalls, and invoke private prepare
and this continuation for 59. It must separately prove actual relocations,
stack geometry and owner lifetimes. The retained callback pre-call RSP is
`syscall_stack_top - 224`; a nested stub call adds its own return/alignment use.

## Real image publication remains separate

The existing privileged `src/vfs_exec_image.hepta` has a real `exec_publish`
implementation: it requires interrupts disabled, checks paging mode and active
CR3, validates tables and contents, atomically changes the expected parent
entry, publishes canonical state only after winning that CAS, and reloads CR3.
Its public operation-2 request and reply/state formats are 13456/9024/9024 bytes.
Its hardware geometry also requires those spans and its table pages below
4 MiB. The compact private packet here is 390704 bytes within a 522800-byte
workspace; the runtime105 candidate workspace starts at `0x4d2000`. These are
different ABIs and owner ranges. Calling the older publisher on this packet or
relaxing its bounds would not establish a valid live exec commit.

Actual live publication still needs a compatible packet-to-live-state binding,
current generation and allocation ownership, publication failure ordering,
live return-frame installation and old-image lifetime handling. This component
performs none of those operations. Its evidence has zero guest executions,
zero physical-image copies and zero live image commits. Default runtime adoption
is false, runtime qualification is false, and full Linux acceptance remains
`HOLD`.
