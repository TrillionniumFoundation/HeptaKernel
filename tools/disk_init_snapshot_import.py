# SPDX-License-Identifier: GPL-2.0-only
"""Guard the snapshot and advance the import phase from one native HIA caller."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from build_hia_virtio_snapshot import HEADER, compose_source
import check_disk_init_fault_stack as binding
from virtio_blk_legacy_support import elf

SYMBOL = "native_disk_init_snapshot_import"
VIEWS = "native_disk_init_snapshot_views"
VIEW_ENTRY = ROOT / "src/disk_init_snapshot_views.inc.hepta"
SNAPSHOT = "native_vfs_snapshot"
PREPARE = "native_disk_init_import_prepare"
SOURCE = ROOT / "src/disk_init_snapshot_import.inc.hepta"
DRIVER = ROOT / "src/disk_init_virtio_blk_access.hepta"
READER = ROOT / "src/disk_init_virtio_blk_snapshot.hepta"
INPUT_SHA = "1e25adfbcf330e96ba81948223a6508b65f8fd7eb009ab0023970e8c6d4ea16f"
PARENT = "01b4e2bf15dfb247a10f77b04e17796e31131120dd185cc2f6c6dc9bf7f747bb"
OLD_PREPARE = "6e86dcacaace15dede3e3b188abb4590bf19631a035f53b217fc9a5884dc2abb"


def predecessor():
    data = compose_source(READER.read_bytes(), DRIVER.read_bytes())
    require(sha256(data).hexdigest() == INPUT_SHA, "snapshot source or driver changed")
    return data


def source(views=False):
    body = predecessor()[len(HEADER):].replace(b"fn f0(", b"fn disk_init_read_snapshot(", 1)
    caller = SOURCE.read_bytes()
    if views:
        marker = b"block snapshot(base:u64)"
        require(caller.count(marker) == 1, "lost snapshot entry")
        caller = VIEW_ENTRY.read_bytes() + caller[caller.index(marker):]
    return HEADER + caller + body


def alias(output, data, stem, symbol, *, writer=None):
    raw = output / (stem + ".raw.o")
    obj = output / (stem + ".o")
    raw.write_bytes(data)
    if writer is None:
        run("objcopy", "--redefine-sym", "f0=" + symbol, raw, obj)
    else:
        import disk_init_elf_export as exports
        exports.rename(writer, raw, obj, symbol)
    require(not run("nm", "-u", obj).strip() and
            run("nm", "-g", "--defined-only", obj).split()[1:] == [b"T", symbol.encode()],
            "unexpected snapshot symbol")
    require(elf(data)["sections"][".text"]["data"] == elf(obj.read_bytes())["sections"][".text"]["data"],
            "snapshot alias changed code")
    return obj


def private_binding(original, obj, *, views=False):
    require(digest(original) == PARENT, "unexpected snapshot object")
    prior, new = elf(original.read_bytes()), elf(obj.read_bytes())
    old_wrapper = prior["symbols"][SNAPSHOT]["value"]
    new_wrapper = new["symbols"][VIEWS if views else SYMBOL]["value"]
    first = new_wrapper - old_wrapper
    old = prior["sections"][".text"]["data"][:old_wrapper]
    text = new["sections"][".text"]["data"]
    require(first > 0 and text[first:new_wrapper] == old, "changed private snapshot or driver body")
    calls = [n for n in range(first - 4)
             if text[n] == 0xe8 and n + 5 + struct.unpack_from("<i", text, n + 1)[0] == first]
    require(len(calls) == 1, "missing direct private snapshot call")
    return dict(snapshot_bytes=len(old), snapshot_sha256=sha256(old).hexdigest(),
                snapshot_offset=first, snapshot_return=calls[0] + 5)


def compile_snapshot(output, compiler, objects, *, views=False, writer=None):
    compiler = compiler.resolve(strict=True)
    lock = json.loads((ROOT / "compatibility/hia-kernel-toolchain-lock.json").read_bytes())
    require(digest(compiler) == lock["compiler_sha256"] == COMPILER and digest(objects[96]) == OLD_PREPARE,
            "wrong kernel compiler or import predecessor")
    prior = run(compiler, input=predecessor(), cwd=output, env={"PATH": ""})
    prior_object = alias(output, prior, "snapshot-original", SNAPSHOT, writer=writer)
    require(digest(prior_object) == digest(objects[36]) == PARENT, "could not reproduce original snapshot")
    data = source(views)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source(views) == data, "unstable snapshot compilation")
    obj = alias(output, raw, "snapshot-import", VIEWS if views else SYMBOL, writer=writer)
    (output / "snapshot-import.hepta").write_bytes(data)
    return obj, dict(source_sha256=sha256(data).hexdigest(), object_sha256=digest(obj),
                     compiler_sha256=COMPILER, previous_sha256=PARENT, prepare_sha256=OLD_PREPARE,
                     **private_binding(objects[36], obj, views=views))


def compose(assembly):
    first, after = "snapshot_arguments_site:", "import_arguments_site:"
    require(assembly.count(first) == assembly.count(after) == 1, "lost snapshot or import")
    left, right = assembly.index(first), assembly.index(after)
    require([row.strip()[5:] for row in assembly[left:right].splitlines()
             if row.startswith("    call ")] == [SNAPSHOT, PREPARE], "old snapshot sequence differs")
    return assembly[:left] + """snapshot_arguments_site:
    leaq exec_fetch_context(%rip),%rdi
    movl $512,%esi
snapshot_import_call_site:
    call native_disk_init_snapshot_import
snapshot_import_call_return:
    testq %rax,%rax
    jne fatal_status
""" + assembly[right:]


def bind(image, s, *, combined=False, imported=False):
    require(s["exec_fetch_context"] == s["runtime_state"] == 0x400070 and
            s["exec_fetch_context_end"] == 0x400270 and s["__kernel_end"] <= 0x5DF000 and
            s["DMA"] == 0x5E0000 and s["CTX"] == 0x5F0000 and
            s["DISK"] == 0x800000 and s["DISK_BYTES"] == 4194304 and
            s["state"] == 0x4121E0 and s["import_request_end"] - s["import_request"] == 107,
            "snapshot or import roots differ")
    require("snapshot_call_site" not in s and "import_prepare_call_site" not in s,
            "old snapshot path retained")
    start = s["snapshot_arguments_site"]
    code = bytearray()

    def rel(prefix, name):
        code.extend(prefix)
        code.extend(struct.pack("<i", s[name] - start - len(code) - 4))

    if combined:
        require("snapshot_import_call_site" not in s and SYMBOL not in s and VIEWS in s and
                start == s["snapshot_resources_guard_return"], "old snapshot transport retained")
    else:
        rel(b"\x48\x8d\x3d", "exec_fetch_context")
        code.extend(b"\xbe" + struct.pack("<I", 512))
        require(start + len(code) == s["snapshot_import_call_site"], "snapshot setup differs")
        rel(b"\xe8", SYMBOL)
        require(start + len(code) == s["snapshot_import_call_return"], "snapshot call differs")
        code.extend(b"\x48\x85\xc0")
        rel(b"\x0f\x85", "fatal_status")
    require(start + len(code) == s["import_arguments_site"], "snapshot guard differs")
    if imported:
        require(start + len(code) == s["import_exec_arguments_site"] and
                (not code or binding.section_bytes(image, start, len(code)) == code), "snapshot to exec differs")
        return
    code.extend(b"\xbf" + struct.pack("<I", s["DISK"]))
    code.extend(b"\xbe" + struct.pack("<I", s["DISK_BYTES"]))
    rel(b"\x48\x8d\x15", "import_request")
    code.extend(b"\xb9" + struct.pack("<I", 107))
    rel(b"\x4c\x8d\x05", "state")
    code.extend(b"\x41\xb9" + struct.pack("<I", 9024))
    require(start + len(code) == s["import_call_site"] and
            binding.section_bytes(image, start, len(code)) == code, "snapshot to import transition differs")
