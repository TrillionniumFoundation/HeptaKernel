# Standalone native HIA getcwd for the fixed resident root

`native_vfs_getcwd` owns syscall 79 for the existing immutable resident namespace
whose cwd is exactly `/`. On success it writes the two bytes `2f 00` and returns
the raw syscall length **2**, including the terminating NUL. The source is
standalone ordinary HIA; dispatch, usercopy, guest wiring and runtime
qualification remain outstanding.

The implementation uses the `hepta.hia.program.link-views.v1` profile and the
saved-register and user-window conventions of the existing
[fstat owner](../src/x86_vfs_fstat.hepta) and
[pathname-stat owner](../src/x86_vfs_path_stat.hepta). Its two-function source
has no imports, namespace records, directory selectors or inode-slot storage.
The parent owns newfstatat qualification independently; this component does not
read that owner's source during generation or checking and does not modify it.

## Exact standalone machine ABI

The signature is:

```text
native_vfs_getcwd(saved:readbuf,user:mutbuf) -> (u64) effects(read,write,trap)
```

| Root | Exact length | Access | Meaning |
| --- | ---: | --- | --- |
| `saved` | 128 bytes | Read only | Existing little-endian saved-register block |
| `user` | 4096 bytes | Mutable | Logical user bytes for virtual interval `[0x600000, 0x601000)` |

Each view occupies two scalar register words. The System V x86-64 machine
arguments are `rdi=saved.address`, `rsi=saved.length`, `rdx=user.address`,
`rcx=user.length`; `rax` carries the complete unsigned 64-bit raw result.
There are four argument words, below the existing six-word admission limit.
The expected exported native ABI record has kind 2, parameter kinds `[6,7]`,
result kind 1, effects 14, register words 4, external calls 0 and ordinary
contract 1. One object, one ABI record and zero external relocations are
expected. These are source contract expectations, not measured native evidence.

| Saved byte offset | Consumed value | Width policy |
| --- | --- | --- |
| 0 | Syscall number | Dispatch on the low 32 bits |
| 24 | Linux argument 1: output address | Full unsigned 64 bits |
| 32 | Linux argument 2: size | Full unsigned 64-bit `unsigned long` |

All other saved bytes are ignored and preserved. The saved result register is
not overwritten; the caller must publish the returned `u64` at integration.
A larger request view with an appended namespace is rejected: the caller must
provide the exact 128-byte saved-register view.

The backing roots must be accessible, mutually nonaliasing and stable for the
call, with exclusive access to mutable user bytes. Those are caller admission
preconditions. Logical extent mismatches are handled by this component;
inaccessible host backing or aliased roots are outside this ABI. HIA manipulates
typed views and guest virtual-address integers, never scalar host addresses.

## Validation and publication order

1. Check both exact root extents before reading any saved byte. A mismatch
   returns `-EINVAL` (`-22`). This is the component's ABI error.
2. Read the saved syscall number and mask only that value to its low 32 bits.
   A low word other than 79 returns `-ENOSYS` (`-38`). High number words are
   ignored; an x32-tagged low word such as `0x4000004f` is unsupported.
3. Read the entire size word. Size 0 or 1 returns `-ERANGE` (`-34`) before
   reading or checking the output pointer. Sizes through `UINT64_MAX` are
   otherwise eligible; no 32-bit truncation or signed interpretation occurs.
4. Read the entire output address. Require
   `0x600000 <= output <= 0x600ffe`. Failure returns `-EFAULT` (`-14`). This
   checks exactly the two-byte copy, without adding size to the address or
   demanding that the advertised capacity fit the user window.
5. Convert the admitted address to a bounded view offset, store slash and NUL,
   and return 2. Every fallible contract check and saved-register load precedes
   the first store. No user byte is read.

Negative results use their full two's-complement `u64` representation. Every
refusal preserves both complete roots. Success preserves the saved root and
every user byte outside the exact two-byte output interval. These guarantees
assume the backing-root preconditions above; this source is not a hardware
fault recovery mechanism.

| Input example, with valid roots and syscall 79 | Result |
| --- | --- |
| Output `0x600000`, size 2 | Write `/\0`, return 2 |
| Output `0x600ffe`, size `UINT64_MAX` | Write the final two user bytes, return 2 |
| Output `0x600fff`, size 2 | `-EFAULT`; one accessible byte is insufficient |
| Output `UINT64_MAX`, size 0 or 1 | `-ERANGE`; preserve all bytes |
| Output `(1 << 32) | 0x600000`, size 2 | `-EFAULT`; high pointer bits are retained |
| Output `0x600000`, size `1 << 32` or `1 << 63` | Write `/\0`, return 2 |

There is no pathname input to overlap. The output may replace any existing
bytes inside `user`, including copies of register-shaped data and a previously
written `/\0`. Repeated calls retain result 2. Actual `saved`/`user` backing
aliasing remains outside the caller contract and has no invented errno policy.

## Fixed-cwd scope

The caller admits only the existing resident-root namespace instance, with cwd
permanently `/`. That invariant is policy supplied by the caller, not discovered
from a process or validated from a new mutable namespace structure. Consequently
this ABI needs no canonical FD/OFD/inode state argument and does not inspect or
mutate those external roots. No metadata slot is allocated for the root.

This component supplies no process-specific cwd, chdir, fchdir, mount, chroot,
directory traversal, deleted/unreachable-cwd behavior or general Linux path
semantics. Guest memory transport and syscall entry are also outside this owner.
`runtime_qualified` remains false and `full_linux_acceptance` remains `HOLD`.

## Deterministic author and offline verification

The author holds the complete bounded HIA source and constructs the ABI JSON
deterministically. Its normal authoring mode applies changes only to the source
and ABI paths through `/usr/local/bin/apply_patch`. The check mode compares exact
bytes, performs no writes and fails on drift even under optimized Python.

From the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B tools/author_x86_vfs_getcwd.py --check
PYTHONDONTWRITEBYTECODE=1 python3 -B tests/vfs_getcwd_support.py
python3 -I -S -B tests/test_getcwd_contract.py
python3 -I -S -B tests/test_x86_vfs_getcwd.py
```

These entry points perform no native compilation, native owner calls, linking,
host getcwd calls, guest execution or remote jobs. The test-owned pure oracle
uses Python byte arrays and mathematical offsets and does not import the author,
HIA source, ABI JSON or native support. It predicts the result independently.

A separate source walker reads the actual HIA text and supports only this
owner and its word reader. It checks complete resulting roots, every saved-byte
load, every output store and surrounding Python-array canaries. Its source walk
is bounded to 2048 steps; the actual longest fixture takes 395. These are offline
source checks, not compiler admission, machine execution or hardware guard-page
evidence. Negative source mutations cover number masking, size and pointer
truncation, interval bounds, small-size precedence, both root extents, output
bytes, result length and nonterminating word-reader loops.

The executed offline suite has **26 unittest methods**: 17 source/ABI contract
tests and 9 independent-oracle tests. An isolated child launched outside the
repository checks the test entry point's explicit local import bootstrap. The
first isolated launch failed because that bootstrap was absent; the repaired
entry point and its regression both pass. The workflow now runs these two
offline suites and the deterministic author check. Across the complete expanded
workflow test set, 20 suites pass 492 tests without native or guest execution.
The source campaign compares all
**4,651 deterministic fixtures** against the oracle:

| Fixture group | Count |
| --- | ---: |
| Every valid two-byte output offset | 4,095 |
| Full-width capacities at six output offsets | 96 |
| Invalid output boundaries, high words and overflow endpoints | 52 |
| Size 0/1 precedence, including invalid outputs | 102 |
| Supported syscall with six high words and competing outcomes | 18 |
| Unsupported low syscall words and precedence | 144 |
| Exact, shorter, longer and combined malformed root shapes | 60 |
| Changes to every ignored register word | 52 |
| Output replacing existing bytes within the user view | 32 |

The campaign contains **4,281 successes** and **370 refusals**: 58 `-EFAULT`,
60 `-EINVAL`, 108 `-ERANGE` and 144 `-ENOSYS`. Full-width capacity fixtures
include values whose low 32 bits are zero or one and values for which
`output + size` would overflow a 64-bit sum. Every refusal preserves all bytes;
every source observation verifies both root canaries.

The pinned fixture input/status manifest SHA-256 is
`85d258c916294beb31a078289bbc3f498a0424dfdeb8b3427f6bfe91f899487a`.
The authored HIA contains 2 functions, 13 blocks, 64 operation/terminator lines
and 4,137 bytes, with source SHA-256
`725710b924ec4413d9c1dbe38a11583b5802d6ad0fcec12855bdbea9b999d671`.

## Explicit compile option and parent handoff

An optional compile-only path reuses
`bootstrap_hia_link_views.validate_compiler`,
`build_hia_vfs_linked_io.compile_twice`, the existing ELF reader and
`hia_link_views_support.abi_records`. It requires the already-built, pinned
views compiler directory and a fresh output directory; it never bootstraps a
compiler or selects a different profile:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B tests/vfs_getcwd_support.py --compile \
  --views-compiler-dir /absolute/path/to/link-views-compiler \
  --output /absolute/path/to/fresh-getcwd-build
```

This opt-in path executes the compiler twice, requires identical object bytes,
checks the exact native ABI and absence of external relocations, then rereads
the source/ABI/author and compiler bindings. It writes a compile report with
`admission_executed=false`, `native_owner_calls=0` and `runtime_qualified=false`.
It does not run a prelink gate or invoke the compiled owner. The compile mode
was **not executed** during this bounded implementation; its native result and
admission compatibility remain pending parent verification.

The parent still needs to compile and admit these exact source bytes with the
existing native build/admission tools, execute ordinary native fixtures with
the two-view/four-word ABI and retain source-bound replay evidence. The common
VFS admission helper's empty observation path does not call the owner; a later
native caller must use two views, rather than copying a three-view harness
signature. The `cases()` and `expected()` functions expose immutable inputs and
independent expected roots for that work.

Dispatch integration must route low syscall number 79, supply the exact roots,
publish the full returned `u64`, and preserve the specified refusal order during
real usercopy. Guest integration must independently establish the immutable
root-cwd precondition and qualify the resulting frame and runtime. The workflow
addition is offline-only. No registry, existing owner, frozen checkout or parent
newfstatat source is changed by this standalone addition. Execution and dispatch
integration are independent obligations, not inferred from source-walker tests.
