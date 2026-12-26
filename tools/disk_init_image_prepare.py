# SPDX-License-Identifier: GPL-2.0-only
"""Sequence import, exec and page setup under one explicitly bound SysV caller."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import disk_init_import_exec as execute
import disk_init_pages_loader as pages
import imagecall_contract as contract
from hia_link_views_support import abi_records

SOURCE = ROOT / "src/disk_init_image_prepare.hepta"
SOURCE_SHA = "23169e7f61d16161ee34c872e463fd13f5663d62239b35329e81c280cd92d7cc"
LOCK = ROOT / "compatibility/hia-imagecall/toolchain-lock.json"
LOCK_SHA = "355a849138c9a91b00f6dad0ed292a7c82c57d67531b9ecfe4829f156c49cadc"
EXTERNAL = (contract.SYMBOL, contract.EXEC, contract.PAGES)
PINS = (contract.OBJECT, execute.INITIALIZED_OBJECT, pages.contract.OBJECT)
SITES = ("image_prepare_arguments_site", "image_prepare_call_site", "image_prepare_call_return",
         "loader_alias_retire_guard_return", "anon_stack_arguments_site")
# The public wrapper first pushes RBP, then reserves exactly 128 bytes.
READS = ((71, 16), (85, 24))


def source_paths():
    return {Path(__file__).resolve(), Path(contract.__file__).resolve(), SOURCE, LOCK,
            Path(execute.__file__).resolve(), Path(execute.execute.__file__).resolve(),
            Path(pages.__file__).resolve(), Path(pages.contract.__file__).resolve()}


def compile_owner(output, compiler, importer, loader):
    compiler = compiler.resolve(strict=True)
    require(digest(LOCK) == LOCK_SHA and digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"]
            == contract.COMPILER and (digest(importer), digest(loader)) == PINS[1:], "image inputs differ")
    exports = [row for row in abi_records(importer) if row["kind"] == 2]
    require(exports == [dict(name=contract.EXEC, kind=2, parameters=[6, 7, 7], result=1, effects=14,
                             register_words=6, symbol=2, calls=0, contract=1)], "exec ABI differs")
    pages.contract.inspect_object(loader.read_bytes())
    data = SOURCE.read_bytes()
    require(sha256(data).hexdigest() == SOURCE_SHA, "image source changed")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and digest(SOURCE) == SOURCE_SHA, "unstable image build")
    contract.inspect_object(raw)
    obj = output / "image-prepare.o"
    obj.write_bytes(raw)
    return obj


def compose(assembly):
    start, end = "exec_result_arguments_site:", "loader_alias_retire_guard_return:"
    require(assembly.count(start) == assembly.count(end) == 1, "missing image boundaries")
    left, right = assembly.index(start), assembly.index(end)
    old = assembly[left:right]
    names = [line.strip()[5:] for line in old.splitlines() if line.startswith("    call ")]
    require(names == list(EXTERNAL[1:]) and old.count("    jne fatal_status") == 2, "unexpected image calls")
    return assembly[:left] + """exec_result_arguments_site:
image_prepare_arguments_site:
    movl $DISK,%edi
    movl $DISK_BYTES,%esi
    leaq exec_fetch_context(%rip),%rdx
    movl $83120,%ecx
    leaq startup(%rip),%r8
    movl $66792,%r9d
    movl $20480,%r10d
    pushq %r10
    movl $USER_LOAD,%r10d
    pushq %r10
image_prepare_call_site:
    call native_disk_init_image_prepare
image_prepare_call_return:
    addq $16,%rsp
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind(image, s):
    if "native_disk_init_bootflow" in s:
        from disk_init_bootflow import bind as bind_bootflow
        return bind_bootflow(image, s)
    if "native_disk_init_pipeline" in s:
        from disk_init_pipeline import bind as bind_pipeline
        return bind_pipeline(image, s)
    execute.execute.bind_roots(s, imported=True)
    execute.bind(image, s, initialize=True)
    pages.bind_roots(image, s)
    start, call, after, end, continuation = [s[name] for name in SITES]
    require(start == s["exec_result_arguments_site"] and end == continuation and
            all(image["symbols"][key]["value"] == s[key] for key in (*SITES, *EXTERNAL)) and
            not any(k in image["symbols"] for k in ("exec_result_call_site", "pages_loader_call_site",
                    "loader_context_call_site", "context_request_copy_site", "loader_alias_retire_call_site",
                    "pages_call_site", "native_disk_init_loader_context")), "image transport differs")
    code = bytearray(b"\xbf" + struct.pack("<I", s["DISK"]) + b"\xbe" + struct.pack("<I", s["DISK_BYTES"]))

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    rel(b"\x48\x8d\x15", "exec_fetch_context")
    code.extend(b"\xb9" + struct.pack("<I", 83120))
    rel(b"\x4c\x8d\x05", "startup")
    code.extend(b"\x41\xb9" + struct.pack("<I", 66792))
    for value in (20480, s["USER_LOAD"]):
        code.extend(b"\x41\xba" + struct.pack("<I", value) + b"\x41\x52")
    require(start + len(code) == call, "image argument transport differs")
    rel(b"\xe8", contract.SYMBOL)
    require(start + len(code) == after, "image call differs")
    code.extend(bytes.fromhex("48 83 c4 10 48 85 c0"))
    rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == end and binding.section_bytes(image, start, len(code)) == code,
            "image transport or guard differs")


def verify(images, symbols, raw):
    require(digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "image profile changed")
    returns = contract.bind_images(images, symbols, raw)
    for image in images:
        bind(image, symbols)
        for offset, disp in READS:
            site = symbols[contract.SYMBOL] + offset
            require(binding.section_bytes(image, site, 7) == b"\x48\x8b\x85" + struct.pack("<I", disp),
                    "stack argument load changed")
    return returns


def bind_owners(images, symbols, rows):
    payloads = []
    for name, expected in zip(EXTERNAL, PINS, strict=True):
        owners = [row for row in rows if name in row["exports"]]
        require(len(owners) == 1 and owners[0]["object_sha256"] == expected and
                owners[0]["exports"][name] == symbols[name], "wrong image owner")
        row = owners[0]
        raw = Path(row["path"]).read_bytes()
        require(sha256(raw).hexdigest() == expected, "image owner bytes differ")
        payloads.append(raw)
    return verify(images, symbols, payloads[0])
