#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce an independent whole-image ELF accounting component; text only."""
from __future__ import annotations
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("ELF accounting source reproduction requires assertions enabled")
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
PROFILE = "hepta.hia.program.link-views.v1"
EXPORT = "native_disk_init_elf_accounting"
SOURCE = "src/disk_init_elf_accounting.hepta"
ABI = "compatibility/disk-init-elf-accounting-abi.json"
PROOF = "compatibility/disk-init-elf-accounting-static-proof.json"
DOC = "docs/disk-init-elf-accounting.md"
SOURCE_COMMIT = "255dbe3992576596bbbf57732f1fc01cb13714db"
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
PINNED = json.loads("{\"src/elf64_load_segments.hepta\":{\"path\":\"src/elf64_load_segments.hepta\",\"bytes\":20058,\"sha256\":\"0e553469db062e70bda7b11e3e9a758c3c111fbff8b881260bce4a5ceca63a6a\",\"git_blob\":\"607b1f1af00a972c09d718a6f7873e44216274c9\"},\"src/elf64_load_metadata.hepta\":{\"path\":\"src/elf64_load_metadata.hepta\",\"bytes\":22798,\"sha256\":\"d43ba3291340e7302dd6b0925e5884a48ff78bde3a4abc35977a45d3bd207014\",\"git_blob\":\"edbd921a220ecae9ddf7effca59472ee37108b7b\"},\"src/disk_init_elf_layout.hepta\":{\"path\":\"src/disk_init_elf_layout.hepta\",\"bytes\":10647,\"sha256\":\"8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6\",\"git_blob\":\"4a2b548c1ede31769f1f0da78a6e83add19e0766\"},\"compatibility/disk-init-elf-layout-abi.json\":{\"path\":\"compatibility/disk-init-elf-layout-abi.json\",\"bytes\":1554,\"sha256\":\"fa3699e9be35d56e3aadf58a8fa6b0d26d28af611404b4137e90b14066f759a1\",\"git_blob\":\"c48983168391ff8c44e13efb5b13bf6670e43fa5\"},\"src/disk_init_brk_init.hepta\":{\"path\":\"src/disk_init_brk_init.hepta\",\"bytes\":7902,\"sha256\":\"0fea32fde69df97b44509bba692397e95bf6c92c6e89bde75d73655cbfb89a82\",\"git_blob\":\"3e09b82e35decf63b9c1f32eb66fb0635a2326c1\"},\"compatibility/disk-init-brk-init-abi.json\":{\"path\":\"compatibility/disk-init-brk-init-abi.json\",\"bytes\":6174,\"sha256\":\"206444255633e4a37ee6eb6e54d23f7febda053b228042438b2b40fa1d74a27b\",\"git_blob\":\"bf57b0b5cd2f10914dea51a78d6f9c5c4c8b79d1\"},\"compatibility/elf64-load-metadata-abi.json\":{\"path\":\"compatibility/elf64-load-metadata-abi.json\",\"bytes\":2316,\"sha256\":\"c2615b758da2bdbb315ffd5d0a934671d505d1d478467f9605d0a3ac301a0b0b\",\"git_blob\":\"506062a061799bc27d90acda2fdbdb7c5bc95f48\"},\"compatibility/linux-source-lock.json\":{\"path\":\"compatibility/linux-source-lock.json\",\"bytes\":2595,\"sha256\":\"6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27\",\"git_blob\":\"dabc591ebc7ecb40cb4a6760d783b44412428b89\"},\"compatibility/hia-link-views-toolchain-lock.json\":{\"path\":\"compatibility/hia-link-views-toolchain-lock.json\",\"bytes\":2823,\"sha256\":\"2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67\",\"git_blob\":\"7e6827c207e0cb5755d9f49c5389c14a1163dc3e\"}}")
LINUX_FILES = json.loads("{\"fs/binfmt_elf.c\":{\"git_blob\":\"06d0df1053823eef18c714584d6215570c510cfd\",\"bytes\":58434,\"sha256\":\"4bd3f3734c2b1941fd9e43439ae3d0eb02d62f9d3044678afa9a29a069de25c6\"},\"mm/mmap.c\":{\"git_blob\":\"4bf26b0f1e6e36dc089cfa8abd90b015a943fd77\",\"bytes\":51299,\"sha256\":\"8e51fb1c10fee6943c9edc26b72952137b4098b00cc050ea1e6ade6e27197feb\"},\"include/linux/mm.h\":{\"git_blob\":\"dd09c438fa23ec8d3980ece2e8d833a3c5598f48\",\"bytes\":172434,\"sha256\":\"c294397b9973040f9431604ad4088c957ac7101c777a8e4be91d0ea3f2a37e80\"}}")
AUTHORED = r"""fn native_disk_init_elf_accounting(image:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(image:readbuf,record:mutbuf)
  image_length:usize = buffer.len(image)
  image_minimum:usize = const() {"value":176}
  image_maximum:usize = const() {"value":65536}
  image_long_enough:bool = compare.ge(image_length,image_minimum)
  image_small_enough:bool = compare.le(image_length,image_maximum)
  image_shape:bool = bool.and(image_long_enough,image_small_enough)
  record_length:usize = buffer.len(record)
  record_expected:usize = const() {"value":48}
  record_shape:bool = compare.eq(record_length,record_expected)
  roots_shape:bool = bool.and(image_shape,record_shape)
  branch roots_shape admission(image,record) shape_refusal()
block admission(admit_image:readbuf,admit_record:mutbuf)
  admission_status:u32 = call(admit_image) {"function":"elf_accounting_admit"}
  admission_success:u32 = const() {"value":0}
  whole_image_admitted:bool = compare.eq(admission_status,admission_success)
  branch whole_image_admitted header(admit_image,admit_record) elf_refusal(admission_status)
block header(header_image:readbuf,header_record:mutbuf)
  header_profile_ok:bool = call(header_image) {"function":"elf_accounting_header_profile"}
  branch header_profile_ok layout(header_image,header_record) header_refusal()
block layout(layout_image:readbuf,layout_record:mutbuf)
  fixed_layout_ok:bool = call(layout_image) {"function":"layout_policy"}
  branch fixed_layout_ok accounting(layout_image,layout_record) layout_refusal()
block accounting(account_image:readbuf,account_record:mutbuf)
  accounting_status:u32 = call(account_image,account_record) {"function":"elf_accounting_publish"}
  ret(accounting_status)
block shape_refusal()
  shape_error:u32 = const() {"value":32}
  ret(shape_error)
block elf_refusal(elf_error:u32)
  ret(elf_error)
block header_refusal()
  header_error:u32 = const() {"value":64}
  ret(header_error)
block layout_refusal()
  layout_error:u32 = const() {"value":65}
  ret(layout_error)
end
fn elf_accounting_header_profile(image:readbuf) -> (bool) effects(read,trap) entry(start)
block start(image:readbuf)
  phoff_at:usize = const() {"value":32}
  phoff_raw:u64 = call(image,phoff_at) {"function":"read64"}
  phoff_expected:u64 = const() {"value":64}
  phoff_ok:bool = compare.eq(phoff_raw,phoff_expected)
  phent_at:usize = const() {"value":54}
  phent_raw:u64 = call(image,phent_at) {"function":"read16"}
  phent_expected:u64 = const() {"value":56}
  phent_ok:bool = compare.eq(phent_raw,phent_expected)
  phnum_at:usize = const() {"value":56}
  phnum_raw:u64 = call(image,phnum_at) {"function":"read16"}
  phnum_expected:u64 = const() {"value":2}
  phnum_ok:bool = compare.eq(phnum_raw,phnum_expected)
  header_first:bool = bool.and(phoff_ok,phent_ok)
  header_all:bool = bool.and(header_first,phnum_ok)
  ret(header_all)
end
fn elf_accounting_publish(image:readbuf,record:mutbuf) -> (u32) effects(read,write,trap) entry(start)
block start(image:readbuf,record:mutbuf)
  code_vaddr_at:usize = const() {"value":80}
  code_vaddr:u64 = call(image,code_vaddr_at) {"function":"read64"}
  code_filesz_at:usize = const() {"value":96}
  code_filesz:u64 = call(image,code_filesz_at) {"function":"read64"}
  code_memsz_at:usize = const() {"value":104}
  code_memsz:u64 = call(image,code_memsz_at) {"function":"read64"}
  data_vaddr_at:usize = const() {"value":136}
  data_vaddr:u64 = call(image,data_vaddr_at) {"function":"read64"}
  data_filesz_at:usize = const() {"value":152}
  data_filesz:u64 = call(image,data_filesz_at) {"function":"read64"}
  data_memsz_at:usize = const() {"value":160}
  data_memsz:u64 = call(image,data_memsz_at) {"function":"read64"}
  data_starts_later:bool = compare.ge(data_vaddr,code_vaddr)
  start_data:u64 = select(data_starts_later,data_vaddr,code_vaddr)
  code_file_end:u64 = int.add.wrap(code_vaddr,code_filesz)
  data_file_end:u64 = int.add.wrap(data_vaddr,data_filesz)
  data_file_ends_later:bool = compare.ge(data_file_end,code_file_end)
  end_data:u64 = select(data_file_ends_later,data_file_end,code_file_end)
  code_memory_end:u64 = int.add.wrap(code_vaddr,code_memsz)
  data_memory_end:u64 = int.add.wrap(data_vaddr,data_memsz)
  data_memory_ends_later:bool = compare.ge(data_memory_end,code_memory_end)
  elf_memory_end:u64 = select(data_memory_ends_later,data_memory_end,code_memory_end)
  alignment_add:u64 = const() {"value":4095}
  alignment_mask:u64 = const() {"value":18446744073709547520}
  aligned_input:u64 = int.add.wrap(elf_memory_end,alignment_add)
  start_brk:u64 = bit.and(aligned_input,alignment_mask)
  jump publish(record,start_data,end_data,start_brk,elf_memory_end)
block publish(publish_record:mutbuf,publish_start_data:u64,publish_end_data:u64,publish_start_brk:u64,publish_memory_end:u64)
  magic_at:usize = const() {"value":0}
  record_magic:u64 = const() {"value":3549752701481208136}
  magic_written:u32 = call(publish_record,magic_at,record_magic) {"function":"elf_accounting_store64"}
  version_at:usize = const() {"value":8}
  record_version:u64 = const() {"value":1}
  version_written:u32 = call(publish_record,version_at,record_version) {"function":"elf_accounting_store64"}
  start_data_at:usize = const() {"value":16}
  start_data_written:u32 = call(publish_record,start_data_at,publish_start_data) {"function":"elf_accounting_store64"}
  end_data_at:usize = const() {"value":24}
  end_data_written:u32 = call(publish_record,end_data_at,publish_end_data) {"function":"elf_accounting_store64"}
  start_brk_at:usize = const() {"value":32}
  start_brk_written:u32 = call(publish_record,start_brk_at,publish_start_brk) {"function":"elf_accounting_store64"}
  memory_end_at:usize = const() {"value":40}
  memory_end_written:u32 = call(publish_record,memory_end_at,publish_memory_end) {"function":"elf_accounting_store64"}
  success:u32 = const() {"value":0}
  ret(success)
end
"""
DOCUMENT = r"""# Whole-image ELF accounting for the bounded disk-init profile

This independent HIA source derives Linux-style ELF accounting values from the
same complete, immutable ELF byte view that it checks. It does not accept
caller-supplied start/end numbers as evidence of ELF admission. It is not wired
into shared VM, a syscall route, an exec commit, or RLIMIT_DATA enforcement.

The implementation is authored source plus a static derivation. No native
compilation, native entry, library load, prelink entry, privileged operation or
guest is credited to this component. Full Linux acceptance remains HOLD.

## Interface

```text
native_disk_init_elf_accounting(image:readbuf, record:mutbuf) -> u32
```

The released profile is `hepta.hia.program.link-views.v1`. The two views consume
four machine argument words. The profile already supports the retained complete
ELF admission body and ordinary byte publication used by the earlier metadata
component; the new source requires no new opcode, allocation, foreign call,
compiler capacity or toolchain lock. Source-level expressibility is distinct
from a successful compilation of this new object.

The complete image must have 176 through 65,536 allocated bytes. Record must
have exactly 48 allocated bytes. The caller keeps both roots resident, stable
and pairwise disjoint throughout the synchronous call, and keeps the image
immutable. Shape checks do not prove actual pointer provenance or residence.
There is no scratch root and no input accounting record.

All output words are little-endian u64:

| Offset | Field | Meaning |
| --- | --- | --- |
| 0 | magic | ASCII `HIELFAC1` |
| 8 | version | 1 |
| 16 | start_data | Maximum admitted PT_LOAD p_vaddr, with zero load bias |
| 24 | end_data | Maximum admitted p_vaddr + p_filesz |
| 32 | start_brk | PAGE_ALIGN(maximum admitted p_vaddr + p_memsz) |
| 40 | elf_memory_end | Maximum admitted p_vaddr + p_memsz, before alignment |

This record contains no current break. A later process owner may initialize
current break from start_brk, but must retain start_brk independently of later
byte changes. No live HIABRK01 state is modified here.

## Admission is bound to the same complete image

The source first checks both shapes, then invokes the existing complete
`src/elf64_load_segments.hepta` algorithm. The only admission adaptation is
renaming its first function and deleting the unused reply/scratch parameters
from that function and its entry block. The frozen source references those
two names only in those declarations and never stores to a buffer. All its
remaining body bytes and the read16/read32/read64 helpers are retained exactly.

The fixed e_phoff=64, e_phentsize=56 and e_phnum=2 checks match the original
`layout_metadata` constraints. Since this component takes no separate metadata
root, the former equality checks against e_entry/phoff/phentsize/phnum supplied
in that root have no independent input left to bind. Conceptually the metadata
would be read from this same image; no metadata is trusted or published first.

The original `layout_policy` and `layout_read` functions are copied verbatim.
Thus ET_EXEC, code/data program-header order, flags, file offsets, virtual
addresses, code-header coverage, code p_memsz=4096 and data p_memsz=16384 remain
unchanged. Combined with the complete admission, this retains file bounds,
filesz <= memsz, entry checks, W^X, overlap refusals and the existing accepted
image restrictions. It is the same bounded profile, not a general Linux ELF
loader. No existing source file is changed.

Only after every admission check succeeds are all six p_vaddr/p_filesz/p_memsz
words read. All four accounting values are computed before the first output
store. The existing bounded metadata_store64 writer is retained with only its
private function definition renamed. Six eight-byte stores publish all 48 bytes.

| Status | Meaning |
| --- | --- |
| 0 | Complete record published |
| 1 through 13 | Original complete ELF admission refusal, unchanged |
| 32 | Image or record shape refusal |
| 64 | Fixed program-header geometry refusal |
| 65 | Fixed layout policy refusal |

Every refusal returns before any record write. These are private u32 protocol
statuses, not Linux syscall errno values. The source has no fallible external
provider after admission; normal memory accessibility and exclusive custody
are caller preconditions. Concurrent visibility and recovery from inaccessible
memory are not established.

## File end and memory end stay distinct

The pinned Linux source is commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
In [load_elf_binary](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/binfmt_elf.c#L1215-L1251),
start_data uses the maximum PT_LOAD start, end_data uses the file-backed end,
and elf_brk uses the memory end. Within this fixed ET_EXEC, zero-bias,
nonrandomized profile, initial start_brk is ELF_PAGEALIGN(elf_brk).

For this existing two-segment, zero-bias, nonrandomized profile:

- Code vaddr is 0x40000000, with 176 <= filesz <= memsz = 4096.
- Data vaddr is 0x40004000, with 0 <= filesz <= memsz = 16384.
- start_data is 0x40004000.
- end_data is 0x40004000 + the admitted data p_filesz.
- elf_memory_end is 0x40008000 and start_brk is 0x40008000.

The source reads both file sizes and both memory sizes; it does not substitute
a constant memory end for end_data. If the data segment has BSS, end_data is
strictly below elf_memory_end. The original 32-byte accepted-range record used
by `native_disk_init_brk_init` contains memory ends, so it cannot on its own
supply end_data. This new record fills that data-flow gap without changing the
initializer or claiming that the process owns a mapped heap.

The fixed profile excludes ET_DYN placement, interpreters, relocation, ASLR,
CONFIG_COMPAT_BRK variants, multiple process images and exec replacement. It
does not decide which checked image is the current process image; that binding
remains with the accepting process/exec owner.

## Reproduction and static derivation

`tools/author_disk_init_elf_accounting.py` verifies nine exact existing inputs,
retains and records original/adapted function hashes, generates the HIA source,
ABI, this document and the static derivation, and rereads the complete inputs.
It supports two text-only modes:

```sh
python3 -I -S -B tools/author_disk_init_elf_accounting.py --check
python3 -I -S -B tools/author_disk_init_elf_accounting.py --output-root /absolute/fresh-directory
```

The output mode requires a fresh directory. Neither mode compiles, links,
loads or executes the HIA subject, runs a native gate or creates an ELF fixture.
The static derivation records the exact retained source, fixed-layout arithmetic
bounds, store intervals, graph inventory and named scope limits. It is a
source derivation, not a machine-checked theorem or an observed native campaign.

## Remaining integration boundary

No shared-VM context field, existing brk plan, shadow, receipt, physical owner,
page table, syscall route, resource-limit owner or main runtime is changed.
The current raw RLIMIT_DATA value and the pre-PAGE_ALIGN check/old-break return
adaptor remain separate work. Actual compilation, complete object/text binding,
stack accounting, and any eventual runtime integration need their own evidence.
"""

def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def source_paths():
    return {ROOT / name for name in PINNED}


def inputs():
    result = {}
    for name, expected in PINNED.items():
        raw = (ROOT / name).read_bytes()
        actual = dict(path=name, bytes=len(raw), sha256=sha(raw), git_blob=blob(raw))
        require(actual == expected, "frozen source changed: " + name)
        result[name] = raw
    return result


def functions(raw):
    text = raw.decode("ascii") if isinstance(raw, bytes) else raw
    starts = list(re.finditer(r"(?m)^fn (\w+)\(", text))
    result = {}
    for i, match in enumerate(starts):
        stop = starts[i + 1].start() if i + 1 < len(starts) else len(text)
        body = text[match.start():stop]
        require(body.endswith("end\n"), "incomplete function: " + match[1])
        require(match[1] not in result, "duplicate function: " + match[1])
        result[match[1]] = body
    return result


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def static_graph(source):
    bodies = functions(source)
    arities = {}
    for name, body in bodies.items():
        signature = body.splitlines()[0]
        parameters = re.fullmatch(r"fn \w+\((.*?)\) -> .*", signature)[1]
        arities[name] = len(parameters.split(",")) if parameters else 0
    calls = []
    for name, body in bodies.items():
        labels = {}
        for label, parameters in re.findall(r"(?m)^block (\w+)\((.*?)\)$", body):
            require(label not in labels, "duplicate block: " + name + "/" + label)
            labels[label] = len(parameters.split(",")) if parameters else 0
        require("start" in labels, "missing entry block: " + name)
        for line in body.splitlines():
            jump = re.fullmatch(r"  jump (\w+)\((.*?)\)", line)
            branch = re.fullmatch(r"  branch \S+ (\w+)\((.*?)\) (\w+)\((.*?)\)", line)
            targets = [jump.groups()] if jump else []
            if branch:
                targets += [(branch[1], branch[2]), (branch[3], branch[4])]
            for target, arguments in targets:
                count = len(arguments.split(",")) if arguments else 0
                require(target in labels and labels[target] == count,
                        "branch/jump signature mismatch: " + name + "/" + target)
            call = re.search(r'\bcall\((.*?)\) \{"function":"(\w+)"\}', line)
            if call:
                count = len(call[1].split(",")) if call[1] else 0
                require(call[2] in arities and arities[call[2]] == count,
                        "local call signature mismatch: " + name + "/" + call[2])
                calls.append(dict(caller=name, callee=call[2]))
    text = source.decode("ascii")
    require(not re.search(r"(?m)^import ", text), "external import introduced")
    require(text.count("buffer.store(") == 1, "unexpected store instruction")
    require("buffer.store(" in bodies["elf_accounting_store64"], "store outside retained writer")
    require(all("buffer.store(" not in b for n, b in bodies.items()
                if n != "elf_accounting_store64"), "unexpected mutable path")
    return dict(functions=len(bodies),
                blocks=len(re.findall(r"(?m)^block ", text)),
                indented_statement_lines=sum(line.startswith("  ") for line in text.splitlines()),
                local_call_sites=len(calls), external_imports=0,
                all_local_calls_resolved=True,
                all_branch_and_jump_arities_match=True,
                only_direct_store_function="elf_accounting_store64",
                function_names=list(bodies), calls=calls)


def compose():
    frozen = inputs()
    segment_source = frozen["src/elf64_load_segments.hepta"]
    segment_text = segment_source.decode("ascii")
    original = functions(segment_source)
    require(list(original) == ["elf64_load_segments", "read16", "read32", "read64"],
            "complete admission function inventory changed")
    original_entry = original["elf64_load_segments"]
    original_lines = original_entry.splitlines(keepends=True)
    require(original_lines[0] == "fn elf64_load_segments(image:readbuf,reply:mutbuf,scratch:mutbuf) -> (u32) effects(read,trap) entry(start)\n",
            "admission signature changed")
    require(original_lines[1] == "block start(image:readbuf,reply:mutbuf,scratch:mutbuf)\n",
            "admission entry block changed")
    require(not re.search(r"\breply\b|\bscratch\b", "".join(original_lines[2:])),
            "removed mutable formals are used")
    require("buffer.store(" not in segment_text, "retained admission writes")
    adapted_entry = (
        "fn elf_accounting_admit(image:readbuf) -> (u32) effects(read,trap) entry(start)\n"
        "block start(image:readbuf)\n" + "".join(original_lines[2:]))
    retained = adapted_entry + "".join(original[name] for name in ("read16", "read32", "read64"))
    layout_source = frozen["src/disk_init_elf_layout.hepta"]
    layout = functions(layout_source)
    retained += layout["layout_policy"] + layout["layout_read"]
    metadata_source = frozen["src/elf64_load_metadata.hepta"]
    metadata = functions(metadata_source)
    original_writer = metadata["metadata_store64"]
    writer = original_writer.replace("fn metadata_store64(", "fn elf_accounting_store64(", 1)
    require(writer.replace("fn elf_accounting_store64(", "fn metadata_store64(", 1) == original_writer,
            "writer transformation changed body")
    retained += writer
    for value in ('phoff_expected:u64 = const() {"value":64}',
                  'phent_expected:u64 = const() {"value":56}',
                  'phnum_expected:u64 = const() {"value":2}'):
        require(value in layout["layout_metadata"] and value in AUTHORED,
                "fixed program-header constraint mismatch")
    layout_abi = json.loads(frozen["compatibility/disk-init-elf-layout-abi.json"])
    require(layout_abi["image_bytes"] == [176, 65536] and layout_abi["phnum"] == 2
            and layout_abi["phentsize"] == 56, "fixed layout ABI mismatch")
    init_abi = json.loads(frozen["compatibility/disk-init-brk-init-abi.json"])
    require(init_abi["ranges"]["admitted_words"] ==
            [0x40000000, 0x40001000, 0x40004000, 0x40008000],
            "accepted memory-range contract mismatch")
    require(init_abi["elf_profile"]["elf_type"] == 2
            and init_abi["elf_profile"]["load_bias"] == 0
            and init_abi["elf_profile"]["brk_randomization"] is False,
            "unsupported ELF profile")
    linux_lock = json.loads(frozen["compatibility/linux-source-lock.json"])
    require(linux_lock["linux"]["commit"] == LINUX_COMMIT, "Linux baseline changed")
    views_lock = json.loads(frozen["compatibility/hia-link-views-toolchain-lock.json"])
    require(views_lock["profile"] == PROFILE
            and views_lock["compiler_sha256"] ==
            "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4",
            "released view profile changed")
    source = ("hia-asm.v1 " + PROFILE + " selfhost_elf\nexports(" + EXPORT + ")\n"
              + AUTHORED + retained).encode("ascii")
    graph = static_graph(source)
    require(graph["functions"] == 10, "unexpected complete source function count")
    limits = views_lock["link_payload_limits"]
    require(graph["functions"] <= limits["functions"] and graph["blocks"] <= limits["blocks"]
            and graph["indented_statement_lines"] <= limits["instructions"],
            "source exceeds published profile capacity")
    authored = functions(AUTHORED)
    publish = authored["elf_accounting_publish"]
    require(publish.index("data_memsz:u64 = call(") < publish.index("block publish("),
            "publication moved before input capture")
    require(publish.count('{"function":"elf_accounting_store64"}') == 6,
            "record publication count changed")
    require('code_file_end:u64 = int.add.wrap(code_vaddr,code_filesz)' in publish
            and 'data_file_end:u64 = int.add.wrap(data_vaddr,data_filesz)' in publish
            and 'code_memory_end:u64 = int.add.wrap(code_vaddr,code_memsz)' in publish
            and 'data_memory_end:u64 = int.add.wrap(data_vaddr,data_memsz)' in publish,
            "file and memory end computations changed")
    require('end_data:u64 = select(data_file_ends_later,data_file_end,code_file_end)' in publish
            and 'elf_memory_end:u64 = select(data_memory_ends_later,data_memory_end,code_memory_end)' in publish,
            "distinct end expressions changed")
    require(0x40000000 + 4096 < 0x40004000
            and 0x40004000 + 16384 == 0x40008000
            and ((0x40008000 + 4095) & ~4095) == 0x40008000
            and 0x40008000 + 4095 < 2**64, "fixed-profile arithmetic derivation failed")
    lineage = dict(
        complete_admission=dict(source="src/elf64_load_segments.hepta",
            original_entry_sha256=sha(original_entry.encode()),
            adapted_entry_sha256=sha(adapted_entry.encode()),
            unchanged_entry_tail_sha256=sha("".join(original_lines[2:]).encode()),
            mutable_formals_unused=True,
            transformation="rename first function; remove unused reply/scratch formals from its signature and entry block only",
            unchanged_helpers={n:sha(original[n].encode()) for n in ("read16", "read32", "read64")}),
        fixed_layout=dict(source="src/disk_init_elf_layout.hepta",
            unchanged_functions={n:sha(layout[n].encode()) for n in ("layout_policy", "layout_read")},
            fixed_header_constraints=[["e_phoff",32,8,64],["e_phentsize",54,2,56],["e_phnum",56,2,2]],
            separate_metadata_root=False,
            equality_binding_replaced_by="all fields read from the same immutable complete image"),
        writer=dict(source="src/elf64_load_metadata.hepta",
            original_function="metadata_store64",private_function="elf_accounting_store64",
            original_sha256=sha(original_writer.encode()),adapted_sha256=sha(writer.encode()),
            transformation="rename function definition only"))
    scope = dict(native_compilation=False, native_entries_executed=0,
        native_libraries_loaded=0, native_prelink_entries_executed=0,
        privileged_executions=0, guest_executions=0, linux_reference_executions=0,
        process_image_identity_authenticated=False, physical_ownership_qualified=False,
        physical_effects_qualified=False, whole_record_atomicity_qualified=False,
        shared_vm_integrated=False, syscall_12_qualified=False,
        rlimit_data_enforced=False, full_runtime_stack_qualified=False,
        full_hia_rewrite_complete=False, full_linux_acceptance="HOLD")

    fields = [
        dict(offset=0,name="magic",type="u64",value=int.from_bytes(b"HIELFAC1","little"),ascii="HIELFAC1"),
        dict(offset=8,name="version",type="u64",value=1),
        dict(offset=16,name="start_data",type="u64",expression="max(PT_LOAD.p_vaddr)"),
        dict(offset=24,name="end_data",type="u64",expression="max(PT_LOAD.p_vaddr + PT_LOAD.p_filesz)"),
        dict(offset=32,name="start_brk",type="u64",expression="PAGE_ALIGN(max(PT_LOAD.p_vaddr + PT_LOAD.p_memsz))"),
        dict(offset=40,name="elf_memory_end",type="u64",expression="max(PT_LOAD.p_vaddr + PT_LOAD.p_memsz)")]
    abi = dict(schema="heptakernel.disk-init-elf-accounting-abi.v1",
        status="AUTHORED_SOURCE_AND_STATIC_DERIVATION_ONLY",
        source=SOURCE,source_sha256=sha(source),profile=PROFILE,
        export=EXPORT,parameters=["readbuf","mutbuf"],result="u32",
        effects=["read","write","trap"],machine_argument_words=4,external_imports=[],
        input=dict(kind="same complete immutable ELF bytes",image_bytes=[176,65536],
            supplied_numeric_accounting_values=False,complete_retained_admission_required=True),
        record=dict(bytes=48,encoding="little-endian-u64",fields=fields,
            includes_current_break=False,failure_preserves_all_record_bytes=True,
            success_writes_every_record_byte=True),
        status_codes=dict(success=0,elf_admission="unchanged u32 values 1 through 13",
            shape=32,fixed_program_headers=64,fixed_layout=65,
            statuses_are_linux_errno=False),
        fixed_profile=dict(elf_type=2,load_bias=0,brk_randomization=False,pt_load_count=2,
            page_bytes=4096,code=dict(vaddr=0x40000000,offset=0,flags=5,memsz=4096),
            data=dict(vaddr=0x40004000,offset=4096,flags=6,memsz=16384),
            start_data=0x40004000,elf_memory_end=0x40008000,start_brk=0x40008000,
            end_data="0x40004000 + admitted data p_filesz",
            p_filesz_substituted_with_p_memsz=False),
        validation_order=["shape","complete retained ELF admission","fixed header geometry",
            "unchanged layout policy","read all accounting inputs","derive all output values",
            "publish six bounded words"],
        compiler=dict(lock="compatibility/hia-link-views-toolchain-lock.json",
            compiler_sha256=views_lock["compiler_sha256"],lock_replaced=False,
            source_expressibility_only=True,actual_compilation_qualified=False,
            source_counts={k:graph[k] for k in ("functions","blocks","indented_statement_lines","local_call_sites")},
            existing_limits=limits),
        retained=lineage,source_inputs=PINNED,
        linux_basis=dict(repository="gregkh/linux",commit=LINUX_COMMIT,files=LINUX_FILES,
            primary_function="load_elf_binary",
            semantic_subset="fixed ET_EXEC, two PT_LOAD records, zero bias, no randomized break"),
        caller_preconditions=[
            "Both complete views are actually resident stable allocations with declared extents; mutable record is disjoint from image and live native frames.",
            "The same image bytes remain immutable for the entire synchronous call.",
            "The caller exclusively owns record; no concurrent observer or writer is admitted during its byte stores.",
            "A later process or exec owner must separately bind this checked image and record to the relevant process; this component authenticates bytes and layout, not that ownership.",
            "A later consumer retains start_brk independently of changing current break and separately obtains the current RLIMIT_DATA value."],
        scope=scope)

    proof = dict(schema="heptakernel.disk-init-elf-accounting-static-derivation.v1",
        status="SOURCE_DERIVATION_ONLY",source_commit_basis=SOURCE_COMMIT,
        source=dict(path=SOURCE,bytes=len(source),sha256=sha(source),git_blob=blob(source)),
        source_inputs=PINNED,lineage=lineage,source_graph=graph,
        arithmetic=dict(word_bits=64,page_bytes=4096,
            code_filesz_interval=[176,4096],data_filesz_interval=[0,16384],
            code_file_end_interval=[0x40000000+176,0x40001000],
            data_file_end_interval=[0x40004000,0x40008000],
            max_code_file_end_less_than_min_data_file_end=True,
            start_data=0x40004000,end_data_expression="0x40004000 + data_filesz",
            max_memory_end=0x40008000,page_alignment_result=0x40008000,
            rounding_addition_upper_bound=0x40008000+4095,
            rounding_addition_below_2_pow_64=True,
            bss_distinction="data_filesz < 16384 implies end_data < elf_memory_end"),
        claims=[
            dict(id="same-image-admission",basis="Unchanged complete admission body, with only unused mutable formals erased; all subsequent checks and field reads take the same readbuf."),
            dict(id="fixed-profile-equivalence",basis="Original image bounds and three fixed header values are retained. Original layout_policy/layout_read are byte-identical. Separate metadata-equality operands are absent because no metadata root is accepted."),
            dict(id="distinct-file-and-memory-ends",basis="Only p_filesz operands feed end_data; only p_memsz operands feed elf_memory_end and aligned start_brk."),
            dict(id="initial-break-compatibility",basis="The retained accepted memory ranges and zero-bias/nonrandomized initializer imply start_brk=0x40008000; no current break is changed."),
            dict(id="bounded-publication",basis="All record writes are six calls to the retained 8-byte writer at offsets 0,8,16,24,32,40 after complete admission and all scalar derivations."),
            dict(id="refusal-preservation",basis="All refusal branches return before elf_accounting_publish; complete admission and layout functions contain no buffer.store."),
            dict(id="input-immutability",basis="Image is a readbuf throughout; the sole direct store occurs in the record writer. Physical aliasing and residence remain caller preconditions.")],
        publication_intervals=[[i,i+8] for i in range(0,48,8)],
        validation_kind="static source/lineage/CFG inventory and arithmetic derivation; no subject interpreter or native execution",
        machine_checked_semantics_proof=False,compiled_qualification=False,
        runtime_call_evidence=False,scope=scope)
    require(inputs() == frozen, "complete input readback changed")
    return {SOURCE:source,ABI:json_bytes(abi),PROOF:json_bytes(proof),DOC:DOCUMENT.encode("utf-8")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check", action="store_true", help="compare every generated byte to checked-in outputs")
    modes.add_argument("--output-root", type=Path, help="write all four generated files under a fresh directory")
    args = parser.parse_args()
    try:
        generated = compose()
        destination = ROOT if args.check else args.output_root.resolve()
        if not args.check:
            destination.mkdir(parents=True, exist_ok=False)
        for name, raw in generated.items():
            path = destination / name
            if not args.check:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
            require(path.read_bytes() == raw, "generated output differs: " + name)
        inputs()
        print(json.dumps(dict(schema="heptakernel.disk-init-elf-accounting-source-reproduction.v1",
            status="PASS",mode="check" if args.check else "write",
            generated={name:dict(bytes=len(raw),sha256=sha(raw),git_blob=blob(raw))
                       for name,raw in generated.items()},
            complete_input_readback=True,complete_output_readback=True,
            native_compilations=0,subject_entries_executed=0,native_libraries_loaded=0,
            prelink_entries_executed=0,privileged_executions=0,guest_executions=0,
            full_linux_acceptance="HOLD"),sort_keys=True))
        return 0
    except (ValueError,OSError,UnicodeError,KeyError,TypeError) as exc:
        print(json.dumps(dict(schema="heptakernel.disk-init-elf-accounting-source-reproduction.v1",
            status="FAILED",error=str(exc),subject_entries_executed=0,
            native_compilations=0,full_linux_acceptance="HOLD"),sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
