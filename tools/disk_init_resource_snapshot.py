# SPDX-License-Identifier: GPL-2.0-only
"""Run snapshot I/O only after resource startup and successful device preparation."""
from hashlib import sha256
import json

import disk_init_boot_resources as resource
import disk_init_snapshot_import as snapshot
from disk_init_boot_observe import ROOT, require, run, digest
import snapcall_contract as contract

SYMBOL = resource.SYMBOL

SOURCE = ROOT / "src/disk_init_resource_snapshot.inc.hepta"
LOCK = ROOT / "compatibility/hia-snapcall/toolchain-lock.json"


def source(resource_phase=False):
    original = resource.source(resource_phase)
    require(original.count(b"hepta.hia.program.bootcall.v1") == 1 and
            original.count(b"effects(privilege,read,write,trap)") == 3,
            "resource module structure changed")
    target = original.replace(b"hepta.hia.program.bootcall.v1", b"hepta.hia.program.snapcall.v1")
    names = [resource.SYMBOL, resource.device.SYMBOL]
    for name in names:
        start = b"fn " + name.encode() + b"("
        require(target.count(start) == 1, "missing resource function")
        left = target.index(start)
        right = target.index(b"\n", left)
        header = target[left:right]
        require(b"effects(privilege,read,write,trap)" in header, "resource effects changed")
        target = target[:left] + header.replace(b"privilege,", b"privilege,atomic,") + target[right:]
    declaration = b"import native_disk_init_snapshot_views(mutbuf,mutbuf) -> (u64) effects(privilege,atomic,read,write,trap)\n"
    call = b'  result:u64 = call(ready,control) {"function":"native_disk_init_device_prepare"}\n'
    require(target.count(call + b"  ret(result)\n") == 1, "lost device setup result")
    target = target.replace(call + b"  ret(result)\n", call + SOURCE.read_bytes())
    return target.replace(b"fn ", declaration + b"fn ", 1)


def compile_owner(output, compiler, objects, predecessor, previous, terminal, *, phase):
    compiler = compiler.resolve(strict=True)
    require(digest(LOCK) == "80822d7dd58e9c517350842c19610ce546ed4b53795a79ccf2c4cba75068c011" and
            digest(compiler) == json.loads(LOCK.read_bytes())["compiler_sha256"] == contract.COMPILER,
            "wrong Snap-call compiler")
    require(digest(predecessor) == previous["object_sha256"] and digest(terminal) == contract.TERMINAL,
            "unexpected resource or reader implementation")
    original = resource.source(phase)
    require(sha256(original).hexdigest() == previous["source_sha256"], "resource source changed")
    providers = [objects[i] for i in resource.OBJECT_INDICES]
    graph = json.loads((output / "boot-resources-admission/graph.json").read_bytes())
    require(graph["prelink"]["admitted_object_sha256"] == [digest(obj) for obj in providers],
            "resource closure changed")
    ordinary = contract.bind_ordinary(providers)
    data = source(phase)
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(raw and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == contract.COMPILER and source(phase) == data, "unstable Snap-call build")
    record = contract.inspect_object(raw, phase)
    obj = output / "resource-snapshot.o"
    obj.write_bytes(raw)
    (output / "resource-snapshot.hepta").write_bytes(data)
    return obj, dict(previous, compiler_sha256=contract.COMPILER, object_sha256=digest(obj),
                     source_sha256=sha256(data).hexdigest(), previous_sha256=digest(predecessor),
                     previous_compiler_sha256=previous["compiler_sha256"], ordinary_bindings=ordinary,
                     snapshot_sha256=contract.TERMINAL, reads_snapshot=True, snapcall_records=7,
                     snapcall_relocations=6, metadata_sha256=record["metadata_sha256"])


def compose(assembly):
    start, end = "snapshot_arguments_site:", "import_arguments_site:"
    require(assembly.count(start) == assembly.count(end) == 1, "missing snapshot transport")
    left, right = assembly.index(start), assembly.index(end)
    old = assembly[left:right]
    require(old.count("    call ") == old.count("    call " + snapshot.SYMBOL + "\n") == 1 and
            old.count("    jne fatal_status") == 1, "snapshot setup changed")
    return assembly[:left] + "snapshot_arguments_site:\nsnapshot_resources_guard_return:\n" + assembly[right:]
