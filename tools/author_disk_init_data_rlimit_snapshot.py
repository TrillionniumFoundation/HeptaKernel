#!/usr/bin/env python3
"""Deterministically author bounded RLIMIT_DATA snapshot source; never execute HIA."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = "6b9906981fa80ff82287fc8769d16dbf447d8fcb"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PROFILE = "hepta.hia.program.link-views.v1"
EXPORT = "native_disk_init_data_rlimit_snapshot"
SOURCE = "src/disk_init_data_rlimit_snapshot.hepta"
ABI = "compatibility/disk-init-data-rlimit-snapshot-abi.json"
PROOF = "compatibility/disk-init-data-rlimit-snapshot-static-proof.json"
DOCUMENT_PATH = "docs/disk-init-data-rlimit-snapshot.md"
OUTPUTS = (SOURCE, ABI, PROOF, DOCUMENT_PATH)
PINNED = json.loads(r'''[
  {
    "path": "src/disk_init_brk_plan.hepta",
    "git_blob": "8e21f07008993d3a0522e86b69d9a23bc49e0f21",
    "bytes": 23253,
    "sha256": "009f332cf3273ea6ae41663b3caef1a9cba2972f56dce538539b0ff078631c29"
  },
  {
    "path": "compatibility/disk-init-brk-plan-abi.json",
    "git_blob": "98488b3cd8f1dc1740e8c037fdeac8f939b8187e",
    "bytes": 8553,
    "sha256": "22d3d9d764f6d14896134ffb40d11598c00f5b0935dd41f510655a38e5aa30b1"
  },
  {
    "path": "compatibility/disk-init-exit-publish-abi.json",
    "git_blob": "53846bd15d75648c3eaea9d0e3de4e8abd656353",
    "bytes": 2040,
    "sha256": "478f19f11d7f58839c66dae26e2e47c1c95928b0ea20fc17ae1ea8b7faf71121"
  },
  {
    "path": "compatibility/disk-init-user-context-abi.json",
    "git_blob": "2c000c03318e167ca5d43b0ce44298250f16b912",
    "bytes": 3203,
    "sha256": "6a7f7b7f97bbec20efa2851737ac8c3f6646f075966c66566a9cfa9afc6820b5"
  },
  {
    "path": "compatibility/linux-data-rlimit-abi.json",
    "git_blob": "fc6c86ad6656d093cadca9bbce75b5b03971b1d4",
    "bytes": 4658,
    "sha256": "f2828ae132c49e5491eb50f7d19b9925a8146dbbdfa76005921bb96879b7b19d"
  },
  {
    "path": "compatibility/linux-source-lock.json",
    "git_blob": "dabc591ebc7ecb40cb4a6760d783b44412428b89",
    "bytes": 2595,
    "sha256": "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27"
  },
  {
    "path": "compatibility/hia-link-views-toolchain-lock.json",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
  }
]''')
LINUX_FILES = json.loads(r'''[
  {
    "path": "kernel/sys.c",
    "git_blob": "755bfa5ccd92c632298a84954e79e662cef0e442",
    "bytes": 74599,
    "sha256": "bfe454bcaac293a9ffc64947bde56916624b573caafe0e90f7ae45269c55122e"
  },
  {
    "path": "include/uapi/linux/resource.h",
    "git_blob": "4fc22908bc0901ea401a1a99899de9b2d1be9ed6",
    "bytes": 2610,
    "sha256": "42f158b8dbdb7ad125a7d8c294e58a7f1a0a14107522fbaa2bb7fd92f1ba1922"
  },
  {
    "path": "include/uapi/asm-generic/resource.h",
    "git_blob": "f12db7a0da643b6488391c955644b8321a707358",
    "bytes": 1887,
    "sha256": "ff487485f1e1b56fa1f4199272288f9984956b9f6b33e56a88544bf87093284d"
  },
  {
    "path": "arch/x86/include/uapi/asm/bitsperlong.h",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  {
    "path": "include/linux/mm.h",
    "git_blob": "dd09c438fa23ec8d3980ece2e8d833a3c5598f48",
    "bytes": 172434,
    "sha256": "c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80"
  }
]''')
AUTHORED = r'''fn native_disk_init_data_rlimit_snapshot(state:readbuf,limits:readbuf,snapshot:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(state:readbuf,limits:readbuf,snapshot:mutbuf)
  state_length:usize = buffer.len(state)
  limits_length:usize = buffer.len(limits)
  snapshot_length:usize = buffer.len(snapshot)
  state_bytes:usize = const() {"value":64}
  limits_bytes:usize = const() {"value":16}
  snapshot_bytes:usize = const() {"value":104}
  state_exact:bool = compare.eq(state_length,state_bytes)
  limits_exact:bool = compare.eq(limits_length,limits_bytes)
  snapshot_exact:bool = compare.eq(snapshot_length,snapshot_bytes)
  inputs_exact:bool = bool.and(state_exact,limits_exact)
  roots_exact:bool = bool.and(inputs_exact,snapshot_exact)
  branch roots_exact shaped(state,limits,snapshot) shape_refused()
block shaped(shaped_state:readbuf,shaped_limits:readbuf,shaped_snapshot:mutbuf)
  state_valid:bool = call(shaped_state) {"function":"data_rlimit_valid_brk_state"}
  branch state_valid limits_admission(shaped_state,shaped_limits,shaped_snapshot) state_refused()
block limits_admission(admitted_state:readbuf,admitted_limits:readbuf,admitted_snapshot:mutbuf)
  soft_at:usize = const() {"value":0}
  hard_at:usize = const() {"value":8}
  soft:u64 = call(admitted_limits,soft_at) {"function":"data_rlimit_read_word"}
  hard:u64 = call(admitted_limits,hard_at) {"function":"data_rlimit_read_word"}
  limits_ordered:bool = compare.le(soft,hard)
  branch limits_ordered capture(admitted_state,admitted_snapshot,soft,hard) limits_refused()
block capture(capture_state:readbuf,capture_snapshot:mutbuf,capture_soft:u64,capture_hard:u64)
  capture_magic_at:usize = const() {"value":0}
  capture_magic:u64 = call(capture_state,capture_magic_at) {"function":"data_rlimit_read_word"}
  capture_version_at:usize = const() {"value":8}
  capture_version:u64 = call(capture_state,capture_version_at) {"function":"data_rlimit_read_word"}
  capture_epoch_at:usize = const() {"value":16}
  capture_epoch:u64 = call(capture_state,capture_epoch_at) {"function":"data_rlimit_read_word"}
  capture_minimum_break_at:usize = const() {"value":24}
  capture_minimum_break:u64 = call(capture_state,capture_minimum_break_at) {"function":"data_rlimit_read_word"}
  capture_current_break_at:usize = const() {"value":32}
  capture_current_break:u64 = call(capture_state,capture_current_break_at) {"function":"data_rlimit_read_word"}
  capture_absolute_address_ceiling_at:usize = const() {"value":40}
  capture_absolute_address_ceiling:u64 = call(capture_state,capture_absolute_address_ceiling_at) {"function":"data_rlimit_read_word"}
  capture_arena_start_at:usize = const() {"value":48}
  capture_arena_start:u64 = call(capture_state,capture_arena_start_at) {"function":"data_rlimit_read_word"}
  capture_arena_end_at:usize = const() {"value":56}
  capture_arena_end:u64 = call(capture_state,capture_arena_end_at) {"function":"data_rlimit_read_word"}
  snapshot_magic:u64 = const() {"value":3554537767496206664}
  snapshot_version:u64 = const() {"value":1}
  snapshot_resource:u64 = const() {"value":2}
  output_soft_at:usize = const() {"value":24}
  written_soft:u32 = call(capture_snapshot,output_soft_at,capture_soft) {"function":"data_rlimit_write_word"}
  output_hard_at:usize = const() {"value":32}
  written_hard:u32 = call(capture_snapshot,output_hard_at,capture_hard) {"function":"data_rlimit_write_word"}
  output_state_magic_at:usize = const() {"value":40}
  written_state_magic:u32 = call(capture_snapshot,output_state_magic_at,capture_magic) {"function":"data_rlimit_write_word"}
  output_state_version_at:usize = const() {"value":48}
  written_state_version:u32 = call(capture_snapshot,output_state_version_at,capture_version) {"function":"data_rlimit_write_word"}
  output_state_epoch_at:usize = const() {"value":56}
  written_state_epoch:u32 = call(capture_snapshot,output_state_epoch_at,capture_epoch) {"function":"data_rlimit_write_word"}
  output_state_minimum_break_at:usize = const() {"value":64}
  written_state_minimum_break:u32 = call(capture_snapshot,output_state_minimum_break_at,capture_minimum_break) {"function":"data_rlimit_write_word"}
  output_state_current_break_at:usize = const() {"value":72}
  written_state_current_break:u32 = call(capture_snapshot,output_state_current_break_at,capture_current_break) {"function":"data_rlimit_write_word"}
  output_state_absolute_address_ceiling_at:usize = const() {"value":80}
  written_state_absolute_address_ceiling:u32 = call(capture_snapshot,output_state_absolute_address_ceiling_at,capture_absolute_address_ceiling) {"function":"data_rlimit_write_word"}
  output_state_arena_start_at:usize = const() {"value":88}
  written_state_arena_start:u32 = call(capture_snapshot,output_state_arena_start_at,capture_arena_start) {"function":"data_rlimit_write_word"}
  output_state_arena_end_at:usize = const() {"value":96}
  written_state_arena_end:u32 = call(capture_snapshot,output_state_arena_end_at,capture_arena_end) {"function":"data_rlimit_write_word"}
  output_version_at:usize = const() {"value":8}
  written_version:u32 = call(capture_snapshot,output_version_at,snapshot_version) {"function":"data_rlimit_write_word"}
  output_resource_at:usize = const() {"value":16}
  written_resource:u32 = call(capture_snapshot,output_resource_at,snapshot_resource) {"function":"data_rlimit_write_word"}
  output_magic_at:usize = const() {"value":0}
  written_magic:u32 = call(capture_snapshot,output_magic_at,snapshot_magic) {"function":"data_rlimit_write_word"}
  snapshot_success:u32 = const() {"value":0}
  ret(snapshot_success)
block shape_refused()
  shape_status:u32 = const() {"value":1}
  ret(shape_status)
block state_refused()
  state_status:u32 = const() {"value":2}
  ret(state_status)
block limits_refused()
  limits_status:u32 = const() {"value":3}
  ret(limits_status)
end
'''
DOCUMENT = r'''# RLIMIT_DATA snapshot metadata

This independent bounded component preserves a validated `HIABRK01` state
together with a Linux-style RLIMIT_DATA soft/hard pair. It supplies an explicit
byte representation for later admission work. It does not install a limit,
identify a process, change a break, or enforce a memory limit.

The component is authored HIA plus a source-level derivation. Native compilation,
native calls, library loading, runtime installation, physical effects, and Linux
syscall qualification have not been performed by this source package.

## Interface and separate units

```text
native_disk_init_data_rlimit_snapshot(
    state: readbuf[64],
    limits: readbuf[16],
    snapshot: mutbuf[104]
) -> u32
```

The released `hepta.hia.program.link-views.v1` profile represents each view as a
pointer/length pair. These three views occupy the existing six machine argument
words. The source has one export, local helper calls, and no imports. Its declared
effects are read, write, and trap; no allocation or privileged effect is used.

The two input limit words are unsigned little-endian 64-bit quantities:
`rlim_cur` at offset 0 and `rlim_max` at offset 8. They are **byte amounts**.
In contrast, the existing brk state word at offset 40, historically named
`resource_byte_limit`, is an **absolute break-address ceiling**. This component
preserves that word and labels its output meaning `absolute_address_ceiling`.
It never derives a soft limit from the ceiling or substitutes one for the other.

The output is a 104-byte little-endian record:

| Offset | Bytes | Field | Source |
| ---: | ---: | --- | --- |
| 0 | 8 | magic = `HIRLDAT1` | Constant record discriminator |
| 8 | 8 | version = 1 | Constant format version |
| 16 | 8 | resource = 2 | `RLIMIT_DATA` |
| 24 | 8 | soft_limit_bytes | Full input `rlim_cur` |
| 32 | 8 | hard_limit_bytes | Full input `rlim_max` |
| 40 | 8 | brk.magic | Original state offset 0 |
| 48 | 8 | brk.version | Original state offset 8 |
| 56 | 8 | brk.epoch | Original state offset 16 |
| 64 | 8 | brk.minimum_break | Original state offset 24 |
| 72 | 8 | brk.current_break | Original state offset 32 |
| 80 | 8 | brk.absolute_address_ceiling | Original state offset 40 |
| 88 | 8 | brk.heap_arena_start | Original state offset 48 |
| 96 | 8 | brk.heap_arena_end | Original state offset 56 |

Bytes 40 through 103 are the complete original brk record, without normalization.
The minimum remains a minimum-break field. This snapshot does not establish that
it equals an ELF `start_brk` for every Linux personality. The separate whole-image
ELF accounting component supplies file-data and memory-end distinctions; it is
not invoked or claimed authenticated here.

## Validation and publication

The source first requires exact root lengths 64, 16, and 104. It then reuses the
complete existing `brk_valid_state` body, with private function identifiers
renamed. That body checks the original magic and version, a nonzero byte epoch,
aligned bounded arena geometry, and the existing order:

```text
arena_start <= minimum_break <= current_break
            <= absolute_address_ceiling <= arena_end
```

The arena remains nonempty, at most 64 pages, and within the retained x86-64
four-level userspace bound. These numerical checks do not reserve addresses or
establish physical ownership. A maximum-value brk epoch is accepted for a
read-only snapshot; this component neither increments it nor admits a mutation.

The only relation imposed on the limit pair is unsigned `soft <= hard`.
Every bit of both words is copied. `UINT64_MAX` means infinity in the pinned
x86-64 LP64 resource-limit representation. Finite soft with infinite hard and
infinite soft with infinite hard are representable. Infinite soft with finite
hard is rejected by the same ordering check. Zero limits are representable.

No check requires the soft limit to cover current allocation, current break,
ELF data bytes, or the absolute address ceiling. A valid pair below current use
can therefore be saved. For example, a valid state with a nonzero heap span
and the pair `(0, 0)` remains a valid snapshot. This is a statement about
representing already admitted limit state, not permission to change a process's
hard limit. The source does not compute current data use or invoke
`native_linux_check_data_rlimit`; the latter is a separate admission primitive.

All validation and every input payload read finish before the first output
write. The two full limit words and all eight brk words are captured before
publication. Success writes all 104 output bytes using the retained bounded
word writer, with the record magic written last. This is bytewise publication;
the final discriminator is not an atomic commit protocol or a synchronization
primitive. No asynchronous observer or writer is permitted by the caller
contract.

| Result | Meaning | Root effects |
| ---: | --- | --- |
| 0 | Snapshot saved | Both read-only roots unchanged; all 104 output bytes assigned |
| 1 | A root length differs from its exact contract | No payload read and no write |
| 2 | Original brk state validation failed | No write |
| 3 | Soft limit exceeds hard limit | No write |

These are private component statuses, not Linux errno returns. Refusal preserves
all root bytes under valid disjoint transport. Success is conditional on stable,
resident allocations, a writable output, and the released view alias contract.
The two read-only views may share storage if their interpretation remains valid;
the mutable view must be disjoint from both inputs and from live native frames.

## Linux source basis

The pinned baseline is
[`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The ABI and static derivation record exact file blobs, byte sizes, and SHA256s.

- [`include/uapi/linux/resource.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/resource.h)
  defines the soft/hard pair.
- [`include/uapi/asm-generic/resource.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/resource.h)
  assigns RLIMIT_DATA number 2 and defines the all-ones infinity value.
- [`arch/x86/include/uapi/asm/bitsperlong.h`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/bitsperlong.h)
  selects a 64-bit unsigned long for x86-64 without ILP32. x32 is excluded.
- [`kernel/sys.c`, `do_prlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c#L1503)
  rejects soft greater than hard, performs permission/security checks, and
  serializes access to the task's actual limit table. It does not reject an
  RLIMIT_DATA pair merely because it is below current use.
- [`include/linux/mm.h`, `check_data_rlimit`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/mm.h#L4221)
  uses a byte soft limit with unaligned break and ELF data values. This snapshot
  does not replace or reorder that later check.

The existing `process_state` contract is a 32-byte terminal record containing
state, exit status, terminating syscall, and cleanup status. The 192-byte user
context contains entry/register and callback geometry. Neither is a task
resource-limit owner. Their pinned ABIs are source inputs to this derivation so
the component cannot silently claim such an owner exists.

## Ownership and remaining integration

The caller must obtain the limit pair from the intended process's authoritative
resource state and the brk record from its authoritative memory state. It must
keep both stable for the complete call and own the output exclusively. This
component cannot authenticate a process ID, pin a task lifetime, acquire the
Linux task/group or mmap lock, check capabilities, or prove that two supplied
views refer to the same process and instant.

The brk epoch belongs only to the brk record. It is not an RLIMIT generation,
does not detect a later limit update, and does not prevent replay of a saved
snapshot. A later owner and coordinator must establish live association and
synchronization and must reject stale input as required by its own contract.
This package adds no owner token or synthetic generation that would imply that
those obligations have been met.

A later raw-break admission stage can consume the saved soft limit, separately
bound ELF accounting, and a matching current break before page alignment. That
stage, capability-aware limit mutation, shared-VM installation, actual syscall
12, physical memory effects, architectural return, and full Linux compatibility
remain outside this source package. Full Linux acceptance remains **HOLD**.

## Reproducible source checks

```sh
python3 -I -S -B tools/author_disk_init_data_rlimit_snapshot.py --check
python3 -I -S -B tools/author_disk_init_data_rlimit_snapshot.py --output-root FRESH
```

The author verifies seven frozen repository dependencies, reproduces the HIA,
ABI, static derivation, and this document, and rereads every input and output.
Its independent syntax/type walk resolves local calls and control-flow edges,
checks the original helper transformations and output word bindings, and records
the source-only read/write bounds. It does not call a compiler, linker, native
entry, library loader, reference kernel, or guest. No native behavior is inferred
from those source checks.
'''


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def identity(path):
    raw = Path(path).read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))


def source_paths():
    return tuple(row["path"] for row in PINNED)


def frozen_inputs():
    result = {}
    for row in PINNED:
        path = ROOT / row["path"]
        require(path.is_file() and not path.is_symlink(), "missing or symbolic input: " + row["path"])
        raw = path.read_bytes()
        require(len(raw) == row["bytes"] and sha(raw) == row["sha256"]
                and git_blob(raw) == row["git_blob"], "frozen input changed: " + row["path"])
        result[row["path"]] = raw
    return result


def functions(source):
    text = source.decode("ascii") if isinstance(source, bytes) else source
    result = {}
    for match in re.finditer(r"(?ms)^fn (\w+)\(.*?^end\n", text):
        name, body = match[1], match[0]
        require(name not in result, "duplicate function " + name)
        result[name] = body
    require(result and text.count("\nfn ") + int(text.startswith("fn ")) == len(result),
            "incomplete function parsing")
    return result


def parameters(text):
    if not text:
        return []
    parsed = []
    for item in text.split(","):
        match = re.fullmatch(r"(\w+):(readbuf|mutbuf|usize|u64|u32|u8|bool)", item)
        require(match is not None, "invalid typed parameter: " + item)
        parsed.append(match.groups())
    require(len({name for name, _ in parsed}) == len(parsed), "duplicate parameter")
    return parsed


def arguments(text):
    return text.split(",") if text else []


def static_graph(source):
    """Resolve types and graph edges only; this is not a HIA interpreter."""
    bodies = functions(source)
    signatures = {}
    blocks_by_function = {}
    for name, body in bodies.items():
        header = re.fullmatch(r"fn (\w+)\((.*?)\) -> \((u64|u32|u8|bool|usize)\) effects\((.*?)\) entry\((\w+)\)",
                              body.splitlines()[0])
        require(header is not None and header[1] == name, "function signature " + name)
        signatures[name] = dict(parameters=parameters(header[2]), result=header[3],
                                effects=set(header[4].split(",")) if header[4] else set(),
                                entry=header[5])
        blocks = {}
        label = None
        for line in body.splitlines()[1:-1]:
            block = re.fullmatch(r"block (\w+)\((.*?)\)", line)
            if block:
                label = block[1]
                require(label not in blocks, "duplicate block " + name + "/" + label)
                blocks[label] = dict(parameters=parameters(block[2]), lines=[])
            else:
                require(label is not None and line.startswith("  "),
                        "instruction outside block " + name)
                blocks[label]["lines"].append(line)
        entry = signatures[name]["entry"]
        require(entry in blocks and blocks[entry]["parameters"] == signatures[name]["parameters"],
                "entry signature mismatch " + name)
        blocks_by_function[name] = blocks

    calls, edges = [], []
    typed_instructions = 0
    for name, blocks in blocks_by_function.items():
        sig = signatures[name]
        for label, block in blocks.items():
            env = dict(block["parameters"])
            terminated = False

            def argtypes(text):
                names = arguments(text)
                require(all(value in env for value in names),
                        "undefined operand " + name + "/" + label + ": " + text)
                return [env[value] for value in names]

            def bind_edge(target, text):
                require(target in blocks, "unknown control-flow target " + target)
                require(argtypes(text) == [kind for _, kind in blocks[target]["parameters"]],
                        "control-flow types changed " + name + "/" + target)
                edges.append(dict(function=name, source=label, target=target))

            for line in block["lines"]:
                require(not terminated, "instruction after terminator " + name + "/" + label)
                jump = re.fullmatch(r"  jump (\w+)\((.*?)\)", line)
                branch = re.fullmatch(r"  branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)", line)
                ret = re.fullmatch(r"  ret\((.*?)\)", line)
                if jump:
                    bind_edge(jump[1], jump[2])
                    terminated = True
                    continue
                if branch:
                    require(branch[1] in env and env[branch[1]] == "bool", "non-bool branch")
                    bind_edge(branch[2], branch[3])
                    bind_edge(branch[4], branch[5])
                    terminated = True
                    continue
                if ret:
                    require(argtypes(ret[1]) == [sig["result"]], "return type changed")
                    terminated = True
                    continue
                instruction = re.fullmatch(
                    r"  (?:(\w+):(\w+)|(_)) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?", line)
                require(instruction is not None, "unknown instruction " + line)
                dst, kind, ignored, op, args, attrs_text = instruction.groups()
                attrs = json.loads(attrs_text) if attrs_text else {}
                types = argtypes(args)
                needed_effects = set()
                if op == "const":
                    require(not types and set(attrs) == {"value"}, "constant shape")
                    limits = dict(u64=2**64, usize=2**64, u32=2**32, u8=2**8, bool=2)
                    require(kind in limits and type(attrs["value"]) is int
                            and 0 <= attrs["value"] < limits[kind], "constant bounds")
                    inferred = kind
                elif op == "call":
                    require(set(attrs) == {"function"} and attrs["function"] in signatures,
                            "unresolved or external call")
                    target = signatures[attrs["function"]]
                    require(types == [ty for _, ty in target["parameters"]], "call argument types")
                    inferred = target["result"]
                    needed_effects = target["effects"]
                    calls.append(dict(caller=name, block=label, callee=attrs["function"]))
                elif op == "buffer.len":
                    require(types in (["readbuf"], ["mutbuf"]) and not attrs, "buffer.len types")
                    inferred = "usize"
                elif op == "buffer.load":
                    require(types == ["readbuf", "usize"] and not attrs, "buffer.load types")
                    inferred = "u8"
                    needed_effects = {"read", "trap"}
                elif op == "buffer.store":
                    require(types == ["mutbuf", "usize", "u8"] and not attrs, "buffer.store types")
                    inferred = None
                    needed_effects = {"write", "trap"}
                elif op.startswith("compare."):
                    require(op in {"compare.eq", "compare.ne", "compare.lt", "compare.le",
                                   "compare.gt", "compare.ge"}
                            and len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize", "bool"}
                            and not attrs, "comparison types")
                    inferred = "bool"
                elif op == "bool.and":
                    require(types == ["bool", "bool"] and not attrs, "bool.and types")
                    inferred = "bool"
                elif op in {"int.add.wrap", "int.sub.wrap", "int.mul.wrap",
                            "int.shl.checked", "int.shr.checked", "bit.and", "bit.or"}:
                    require(len(types) == 2 and types[0] == types[1]
                            and types[0] in {"u64", "u32", "u8", "usize"} and not attrs,
                            "integer operation types")
                    inferred = types[0]
                    if op.endswith(".checked"):
                        needed_effects = {"trap"}
                elif op == "int.cast":
                    require(len(types) == 1 and types[0] in {"u64", "u32", "u8", "usize"}
                            and kind in {"u64", "u32", "u8", "usize"}
                            and attrs == {"mode": "wrap"}, "cast types")
                    inferred = kind
                else:
                    raise ValueError("operation outside the bounded source contract: " + op)
                require(needed_effects <= sig["effects"], "undeclared effect " + name)
                if ignored:
                    require(inferred is None, "unexpected ignored scalar result")
                else:
                    require(inferred == kind and dst not in env, "result type or SSA name")
                    env[dst] = kind
                typed_instructions += 1
            require(terminated, "unterminated block " + name + "/" + label)
        reachable = {sig["entry"]}
        while True:
            expanded = reachable | {edge["target"] for edge in edges
                                    if edge["function"] == name and edge["source"] in reachable}
            if expanded == reachable:
                break
            reachable = expanded
        require(reachable == set(blocks), "unreachable block " + name)

    adjacency = {name: {row["callee"] for row in calls if row["caller"] == name}
                 for name in signatures}
    def visit(name, active, finished):
        require(name not in active, "recursive source call graph")
        if name in finished:
            return
        for child in adjacency[name]:
            visit(child, active | {name}, finished)
        finished.add(name)
    completed = set()
    for name in signatures:
        visit(name, set(), completed)
    text = source.decode("ascii")
    require(text.startswith("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"),
            "source profile/export header")
    require(not re.search(r"(?m)^imports?\(", text), "external import introduced")
    require(text.count("buffer.store(") == 1
            and "buffer.store(" in bodies["data_rlimit_write_word"], "unexpected store owner")
    require(text.count("buffer.load(") == 1
            and "buffer.load(" in bodies["data_rlimit_read_word"], "unexpected load owner")
    public = signatures[EXPORT]["parameters"]
    require([kind for _, kind in public] == ["readbuf", "readbuf", "mutbuf"]
            and sum(2 if kind in {"readbuf", "mutbuf"} else 1 for _, kind in public) == 6,
            "public transport exceeds six released argument words")
    return dict(functions=len(bodies), blocks=sum(map(len, blocks_by_function.values())),
                indented_statement_lines=sum(line.startswith("  ") for line in text.splitlines()),
                typed_instructions=typed_instructions, local_call_sites=len(calls),
                control_flow_edges=len(edges), external_imports=0,
                all_calls_and_edges_type_checked=True, all_blocks_reachable=True,
                recursive_source_calls=False, function_names=list(bodies),
                calls=calls, edges=edges)

def compose(frozen):
    original = functions(frozen["src/disk_init_brk_plan.hepta"])
    renames = {
        "brk_valid_state": "data_rlimit_valid_brk_state",
        "brk_read_word": "data_rlimit_read_word",
        "brk_write_word": "data_rlimit_write_word",
    }
    require(all(name in original for name in renames), "retained brk helper missing")
    name_pattern = r"\b(" + "|".join(renames) + r")\b"
    reverse = {value: key for key, value in renames.items()}
    reverse_pattern = r"\b(" + "|".join(reverse) + r")\b"
    retained, lineage = "", {}
    for old, new in renames.items():
        adapted = re.sub(name_pattern, lambda match: renames[match[0]], original[old])
        require(re.sub(reverse_pattern, lambda match: reverse[match[0]], adapted) == original[old],
                "retained function changed beyond identifiers")
        retained += adapted
        lineage[old] = dict(private_name=new, original_sha256=sha(original[old].encode("ascii")),
                            adapted_sha256=sha(adapted.encode("ascii")),
                            transformation="private definition/call identifiers only; all instructions unchanged")
    source = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"
              + AUTHORED + retained).encode("ascii")
    graph = static_graph(source)
    require(graph["functions"] == 4 and graph["local_call_sites"] == 32,
            "unexpected retained call graph")
    brk_abi = json.loads(frozen["compatibility/disk-init-brk-plan-abi.json"])
    expected_state_fields = dict(magic=0, version=8, epoch=16, minimum_break=24,
                                 current_break=32, resource_byte_limit=40,
                                 heap_arena_start=48, heap_arena_end=56)
    require(brk_abi["source_sha256"] == sha(frozen["src/disk_init_brk_plan.hepta"])
            and brk_abi["state"]["fields"] == expected_state_fields
            and brk_abi["state"]["bytes"] == 64
            and brk_abi["state"]["magic"] == int.from_bytes(b"HIABRK01", "little")
            and brk_abi["state"]["version"] == 1
            and brk_abi["state"]["required_order"] ==
            "arena_start <= minimum_break <= current_break <= resource_byte_limit <= arena_end",
            "brk input contract changed")
    views_lock = json.loads(frozen["compatibility/hia-link-views-toolchain-lock.json"])
    require(views_lock["profile"] == PROFILE
            and views_lock["compiler_sha256"] ==
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
            and views_lock["metadata_contract"] == 1, "released views contract changed")
    capacity = views_lock["link_payload_limits"]
    require(graph["functions"] <= capacity["functions"]
            and graph["blocks"] <= capacity["blocks"]
            and graph["indented_statement_lines"] <= capacity["instructions"],
            "authored source exceeds unchanged profile capacity")
    linux_lock = json.loads(frozen["compatibility/linux-source-lock.json"])
    require(linux_lock["linux"]["commit"] == LINUX_COMMIT, "pinned Linux commit changed")
    rlimit_abi = json.loads(frozen["compatibility/linux-data-rlimit-abi.json"])
    require(rlimit_abi["linux_basis"]["commit"] == LINUX_COMMIT
            and rlimit_abi["numeric_contract"]["infinity_u64_decimal"] == str(2**64-1),
            "data limit numeric contract changed")
    exit_abi = json.loads(frozen["compatibility/disk-init-exit-publish-abi.json"])
    require(exit_abi["process_fields"] == dict(state=0, exit_status=8,
            terminating_syscall=16, cleanup_status=24), "terminal process record changed")
    context_abi = json.loads(frozen["compatibility/disk-init-user-context-abi.json"])
    require(context_abi["exact_root_bytes"] == [80, 88, 192]
            and set(context_abi["context_regions"]) == {"gs_descriptor", "initial_frame"},
            "entry context contract changed")

    body = functions(AUTHORED)[EXPORT]
    capture = body.split("block capture(", 1)[1].split("block shape_refused()", 1)[0]
    first_write = capture.index('{"function":"data_rlimit_write_word"}')
    require(capture.rfind('{"function":"data_rlimit_read_word"}') < first_write,
            "input read after publication begins")
    require(body.count('{"function":"data_rlimit_valid_brk_state"}') == 1
            and body.count('{"function":"data_rlimit_read_word"}') == 10
            and body.count('{"function":"data_rlimit_write_word"}') == 13,
            "input capture or output publication call count")
    require("limits_ordered:bool = compare.le(soft,hard)" in body
            and "branch limits_ordered capture(admitted_state,admitted_snapshot,soft,hard) limits_refused()" in body,
            "limit pair admission changed")
    require(not any(token in body for token in ("int.add", "int.sub", "int.mul", "int.shl", "int.shr",
                                                "borrow.", "buffer.store", "buffer.load")),
            "new arithmetic, loan, or direct memory path in export")
    state_names = ["magic", "version", "epoch", "minimum_break", "current_break",
                   "absolute_address_ceiling", "arena_start", "arena_end"]
    expected_writes = [
        ("soft", 24, "capture_soft"), ("hard", 32, "capture_hard"),
        *[("state_" + name, 40 + 8*i, "capture_" + name) for i, name in enumerate(state_names)],
        ("version", 8, "snapshot_version"), ("resource", 16, "snapshot_resource"),
        ("magic", 0, "snapshot_magic")]
    observed_writes = []
    for suffix, offset, value in expected_writes:
        require('output_' + suffix + '_at:usize = const() {"value":' + str(offset) + '}' in capture,
                "output field offset changed")
        line = ('written_' + suffix + ':u32 = call(capture_snapshot,output_' + suffix
                + '_at,' + value + ') {"function":"data_rlimit_write_word"}')
        require(line in capture, "output field provenance changed")
        observed_writes.append(dict(offset=offset, bytes=8, value=value, line_position=capture.index(line)))
    require([row["line_position"] for row in observed_writes] ==
            sorted(row["line_position"] for row in observed_writes), "publication order changed")
    require(sorted(row["offset"] for row in observed_writes) == list(range(0, 104, 8)),
            "output words incomplete, overlapping, or out of bounds")
    for i, name in enumerate(state_names):
        require('capture_' + name + '_at:usize = const() {"value":' + str(8*i) + '}' in capture
                and ('capture_' + name + ':u64 = call(capture_state,capture_' + name
                     + '_at) {"function":"data_rlimit_read_word"}') in capture,
                "complete state capture changed")
    for block in ("shape_refused", "state_refused", "limits_refused"):
        failure = body.split("block " + block + "()", 1)[1].split("block ", 1)[0]
        require("call(" not in failure and "buffer." not in failure,
                "refusal block gained payload access")
    require(all(row["caller"] == EXPORT and row["block"] == "capture"
                for row in graph["calls"] if row["callee"] == "data_rlimit_write_word"),
            "writer reachable from another block")

    scope = dict(native_compilation=False, native_entries_executed=0,
                 native_prelink_entries_executed=0, native_libraries_loaded=0,
                 privileged_executions=0, guest_executions=0, linux_reference_executions=0,
                 native_buffer_behavior_qualified=False, resource_limit_owner_implemented=False,
                 process_identity_authenticated=False, task_lifetime_pinned=False,
                 process_limit_mutation_performed=False, capability_checks_performed=False,
                 concurrent_snapshot_qualified=False, atomic_record_publication_qualified=False,
                 live_limit_generation_available=False, rlimit_data_enforced=False,
                 elf_accounting_bound=False, shared_vm_integrated=False,
                 runtime_activation=False, syscall_12_qualified=False,
                 physical_ownership_qualified=False, physical_effects_qualified=False,
                 full_runtime_stack_qualified=False, architectural_return_qualified=False,
                 full_hia_rewrite_complete=False, full_linux_acceptance="HOLD")
    fields = [
        dict(offset=0, bytes=8, name="magic", value=int.from_bytes(b"HIRLDAT1", "little"), ascii="HIRLDAT1"),
        dict(offset=8, bytes=8, name="version", value=1),
        dict(offset=16, bytes=8, name="resource", value=2, linux_name="RLIMIT_DATA"),
        dict(offset=24, bytes=8, name="soft_limit_bytes", source="limits[0:8]", units="bytes"),
        dict(offset=32, bytes=8, name="hard_limit_bytes", source="limits[8:16]", units="bytes"),
    ]
    for i, name in enumerate(state_names):
        fields.append(dict(offset=40+8*i, bytes=8, name="brk." + name,
                           source="state[" + str(8*i) + ":" + str(8*i+8) + "]",
                           units=("virtual_address" if i >= 3 else
                                  "brk_epoch" if name == "epoch" else "format")))
    statuses = dict(success=0, shape_refused=1, invalid_brk_state=2, invalid_limit_pair=3,
                    values_are_linux_errno=False)
    lower_limit = dict(soft_and_hard_compared_unsigned=True,
                       soft_must_not_exceed_hard=True,
                       soft_must_cover_current_usage=False,
                       soft_must_cover_current_break_address=False,
                       soft_must_cover_absolute_ceiling=False,
                       finite_soft_below_current_usage_representable=True,
                       zero_soft_and_hard_representable=True,
                       infinity_u64_decimal=str(2**64-1),
                       infinity_is_preserved_without_normalization=True,
                       bytes_and_addresses_are_distinct=True,
                       current_data_usage_computed=False,
                       limit_check_primitive_invoked=False,
                       page_alignment_or_address_ceiling_conversion=False)
    abi = dict(schema="heptakernel.disk-init-data-rlimit-snapshot-abi.v1",
               status="AUTHORED_SOURCE_AND_STATIC_DERIVATION_ONLY",
               source=SOURCE, source_sha256=sha(source), profile=PROFILE,
               export=EXPORT, parameters=["readbuf", "readbuf", "mutbuf"],
               result="u32", effects=["read", "write", "trap"],
               machine_argument_words=6, exact_root_bytes=[64, 16, 104],
               imports=[], local_source_call_sites=graph["local_call_sites"],
               state_input=dict(bytes=64, existing_abi="compatibility/disk-init-brk-plan-abi.json",
                                fields=expected_state_fields, validator_retained=True,
                                historical_resource_byte_limit_units="absolute_virtual_address",
                                maximum_epoch_readonly_snapshot_allowed=True),
               limit_input=dict(bytes=16, encoding="little-endian-u64",
                                fields=dict(rlim_cur=0, rlim_max=8),
                                linux_architecture="x86_64 LP64, not x32/ILP32",
                                pair_is_not_an_authorized_setrlimit_request=True),
               snapshot=dict(bytes=104, encoding="little-endian-u64", fields=fields,
                             complete_brk_subrecord=dict(offset=40, bytes=64, all_bytes_preserved=True),
                             publication_word_order=[row["offset"] for row in observed_writes],
                             discriminator_written_last=True,
                             success_writes_all_bytes=True, failure_preserves_all_bytes=True,
                             previous_output_need_not_be_zero=True,
                             generation_for_resource_limits=False),
               semantics=lower_limit, status_codes=statuses,
               validation_order=["exact shapes before payload access",
                                 "unchanged complete brk state validator",
                                 "read full soft/hard pair and check unsigned ordering",
                                 "read complete brk state before output writes",
                                 "write body and version/resource, then discriminator"],
               metadata_expected_not_observed=dict(section=".hia.abi", magic="HIALVW01",
                   version=1, record_count=1, kind=2, parameters=[6,6,7], result=3,
                   effects=14, contract=1, external_call_sites=0),
               source_inputs=PINNED,
               retained=dict(source="src/disk_init_brk_plan.hepta", functions=lineage),
               compiler=dict(lock="compatibility/hia-link-views-toolchain-lock.json",
                   compiler_sha256=views_lock["compiler_sha256"], capacity_unchanged=True,
                   source_counts={key:graph[key] for key in ("functions", "blocks",
                       "indented_statement_lines", "local_call_sites")},
                   limits=capacity, source_expressibility_only=True),
               linux_basis=dict(repository="gregkh/linux", commit=LINUX_COMMIT, files=LINUX_FILES,
                                functions=["do_prlimit", "check_data_rlimit"]),
               caller_preconditions=[
                   "Complete declared views are stable resident allocations; the mutable snapshot is disjoint from both input views and active native frames.",
                   "The authoritative process and memory owner supplies a matching limit pair and brk state and keeps both immutable throughout the complete call.",
                   "The caller owns the output exclusively and admits no concurrent observer or writer while byte stores are in progress.",
                   "The brk epoch is not a resource-limit generation; a later consumer must separately establish freshness and same-process association.",
                   "Permission to mutate a live limit pair, including any hard-limit increase, is outside this read-only snapshot contract."],
               scope=scope)

    proof = dict(schema="heptakernel.disk-init-data-rlimit-snapshot-static-derivation.v1",
                 status="SOURCE_DERIVATION_ONLY", source_commit_basis=SOURCE_COMMIT,
                 source=dict(path=SOURCE, bytes=len(source), sha256=sha(source), git_blob=git_blob(source)),
                 source_inputs=PINNED, retained_functions=lineage, source_graph=graph,
                 output_bindings=[{k:v for k,v in row.items() if k != "line_position"}
                                  for row in observed_writes],
                 shape=dict(input_lengths=[64,16], output_length=104,
                            payload_reads_before_shapes=False),
                 bounds=dict(word_bytes=8, word_loop_index=[0,7], shifts=[0,56],
                             state_read_word_offsets=list(range(0,64,8)),
                             limit_read_word_offsets=[0,8],
                             output_word_offsets=sorted(row["offset"] for row in observed_writes),
                             maximum_state_byte=63, maximum_limit_byte=15,
                             maximum_output_byte=103,
                             retained_word_read_then_write_preserves_every_bit=True),
                 source_success_path=dict(validator_word_reads=8, capture_word_reads=10,
                     total_word_reads=18, payload_byte_loads=144, payload_byte_stores=104,
                     counts_are_static_derivations_not_executed_calls=True,
                     original_readonly_input_bytes=80, original_output_bytes=104,
                     all_payload_reads_before_first_write=True,
                     all_validation_before_first_write=True,
                     no_fallible_decision_after_first_write=True,
                     resident_disjoint_view_preconditions_required=True),
                 limit_laws=lower_limit,
                 derivation=[
                     dict(id="shape-first", basis="The start block contains only lengths/constants/boolean operations and branches to failure or the retained validator."),
                     dict(id="retained-state-admission", basis="All validator instructions and its reader/writer are identical to the pinned brk source after reversible private identifier renames."),
                     dict(id="limit-order-only", basis="The only limit-value comparison is unsigned soft <= hard; neither value participates in address or usage arithmetic."),
                     dict(id="low-limit-representable", basis="For any admitted brk state, soft=hard=0 satisfies the only limit predicate, irrespective of current allocation; this is a symbolic source consequence, not a native run."),
                     dict(id="infinity", basis="UINT64_MAX is copied as a full u64; unsigned pair ordering permits infinite hard and permits infinite soft exactly when hard is also infinite."),
                     dict(id="capture-before-publication", basis="The export reads both limit words and every state word before its first writer call; no input payload is read after that call."),
                     dict(id="complete-word-binding", basis="The thirteen output word offsets are exactly 0,8,...,96, and every state/limit word is bound to its named read value."),
                     dict(id="refusal-preservation", basis="All three refusal blocks return private scalar constants without writer calls; the only writer calls belong to the capture block after admission."),
                     dict(id="process-scope", basis="The pinned terminal process and user-entry context ABIs contain no resource-limit owner; neither a synthetic process identifier nor a limit generation is invented.")],
                 no_actual_execution=True, scope=scope)
    encode = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("utf-8")
    return {SOURCE:source, ABI:encode(abi), PROOF:encode(proof),
            DOCUMENT_PATH:DOCUMENT.encode("utf-8")}, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true", help="read and compare existing generated text only")
    action.add_argument("--output-root", type=Path, help="write generated source artifacts to a fresh directory")
    args = parser.parse_args()
    try:
        author_before = Path(__file__).read_bytes()
        frozen = frozen_inputs()
        outputs, graph = compose(frozen)
        if args.check:
            destination = ROOT
        else:
            destination = args.output_root.resolve()
            require(not destination.exists(), "output directory must be fresh")
            destination.mkdir(parents=True)
            for relative, raw in outputs.items():
                path = destination / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        for relative, raw in outputs.items():
            path = destination / relative
            require(path.is_file() and not path.is_symlink() and path.read_bytes() == raw,
                    "generated output differs: " + relative)
        require(frozen_inputs() == frozen, "source input changed during authoring")
        require(Path(__file__).read_bytes() == author_before, "author changed during operation")
        for relative, raw in outputs.items():
            require((destination / relative).read_bytes() == raw, "final output readback changed")
        report = dict(schema="heptakernel.disk-init-data-rlimit-snapshot-author.v1",
                      status="PASS", operation="check" if args.check else "write-source",
                      output_root=str(destination), source_inputs=PINNED,
                      author=dict(bytes=len(author_before), sha256=sha(author_before),
                                  git_blob=git_blob(author_before)),
                      outputs={name:dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))
                               for name, raw in outputs.items()},
                      source_counts={key:graph[key] for key in ("functions", "blocks",
                          "indented_statement_lines", "typed_instructions",
                          "local_call_sites", "control_flow_edges")},
                      complete_input_and_output_readback=True,
                      native_compilations=0, native_entries_executed=0,
                      native_prelink_entries_executed=0, native_libraries_loaded=0,
                      privileged_executions=0, guest_executions=0)
        print(json.dumps(report, sort_keys=True, separators=(",",":")))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps(dict(schema="heptakernel.disk-init-data-rlimit-snapshot-author.v1",
                              status="FAILED", reason=str(exc), native_entries_executed=0),
                         sort_keys=True, separators=(",",":")))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
