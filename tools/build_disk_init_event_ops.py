#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Move event dispatch and readiness into an independently checked HIA object."""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import build_disk_init_credential_queries as base
import build_disk_init_file_ops_split as split
import build_disk_init_event_select as parent
from build_disk_init_credential_queries import digest, require

SOURCE = ROOT / "src/disk_init_event_ops.inc.hepta"
PINS = ("684a59c095cdad591813ba7d349e3379873982e88f72e598668eea20f62c184a",
        "4a27a3610143e5ad296718594c145a6df36b5775507efe4f7f08756f40bc0f53",
        "dc1975cc0cf9447a04186ee03d59eb4f0702e1bd1adf766c9f6b66fdb562dc18",
        "75aa07766d8ef3e65e912b1fb4273ddf724c4e17a83c605904bcc34b54bb360e",
        "03a9764defe001d457d7fe546d21b3bc6e97ebaf071a7ea0d577781ae3259842",
        "58a511907c2498d68d7b95ef81b927308d7a4cf3b80fb86746f15824dfe082ef")
PARENT = ("389d35688e2a7b3e60c6af4a656c946a558382294ae3e7ae66acaaeb58c094db",
          "d806249a7e1e0159ac0704cd5aca5abd90b645a359a05af2c98914e2e6840f08",
          "cef57f4f03feb7074cd10f623cd13c14845d62ad9e0800c7b3270867ff4e298e",
          "dc1206a958f324801e5b7514526cf40e40c0fb695b0251b08e6355536b27b00e",
          "448d655b64431043dcc1cd582811a09f20688848eca534b4869d92d0d2f59e5f")
ROOTS = ("memfd_dispatch", "metadata_route", "seal_guard")
EVENTS = ("event_route", "event_dispatch", "event_guard", "event_special")
SHARED = {"uc_frame_read_frame", "uc_frame_write_word", "advice_import", "dir_clear",
          "query_object", "seal_inode"}


def partition(source):
    """Keep the exported metadata surface while moving the event call graph."""
    require(digest(source) == PARENT[2], "changed event_select metadata input")
    header, *definitions = re.split(r"(?m)(?=^fn )", source.decode("ascii"))
    profile, exports, *lines = header.splitlines()
    require(profile == split.ORDINARY and exports == "exports(" + ",".join(ROOTS) + ")",
            "unexpected metadata roots")
    imports = split.declarations(lines)
    functions = {fn[3:fn.index("(")]: fn for fn in definitions}
    require(len(functions) == len(definitions) and not functions.keys() & imports.keys(),
            "metadata definitions")
    parts = SOURCE.read_text(encoding="ascii").split("\n\n")
    require(len(parts) == 5 and all(parts), "event split fragments")
    declarations, selector, delegate, prefix, suffix = parts
    boundary = split.declarations(declarations.splitlines())
    require(tuple(boundary) == EVENTS, "event ABI names")
    route = functions["metadata_route"]
    begin = route.index("  event_create_ops:bool =")
    end = route.index("  claim:bool =", begin)
    end = route.index("\n", end)
    functions["metadata_route"] = route[:begin] + selector + route[end:]
    dispatch = functions["memfd_dispatch"]
    begin = dispatch.index("block counter_test(")
    end = dispatch.index("block keep_caps(", begin)
    moved = dispatch[begin:end]
    fallback = "previous_call(sft_u,sft_c,sft_n)"
    require(moved.count(fallback) == 1, "event fallback")
    handlers = prefix + "\n" + moved.replace(fallback, "unhandled()") + suffix
    functions["memfd_dispatch"] = dispatch[:begin] + delegate + "\n" + dispatch[end:]
    original = functions["signalfd_apply"]
    require(original.count('"before_xattrat"') == 1, "signalfd allocation import")
    functions["signalfd_apply"] = original.replace('"before_xattrat"', '"before_xattr"')
    for fn in re.split(r"(?m)(?=^fn )", handlers)[1:]:
        name = fn[3:fn.index("(")]
        require(name not in functions and name not in imports, "duplicate event routine")
        functions[name] = fn
    for name, declaration in boundary.items():
        signature = functions[name].split(" entry(", 1)[0].removeprefix("fn ")
        require("import " + re.sub(r"\w+:", "", signature) == declaration,
                f"event ABI mismatch for {name}")

    def unit(entries, stop):
        todo, selected, used = set(entries), set(), set()
        while todo:
            name = todo.pop()
            if name in stop:
                used.add(name)
                continue
            require(name in functions, f"unknown provider routine {name}")
            selected.add(name)
            fn = functions[name]
            calls = re.findall(r'\{"function":"(\w+)"\}', fn)
            require(len(calls) == fn.count(" = call("), f"unrecognized call in {name}")
            todo.update(set(calls) - selected)
        require(used == stop.keys(), "unexpected event provider import set")
        head = [profile, "exports(" + ",".join(entries) + ")", *stop.values()]
        body = "".join(fn for name, fn in functions.items() if name in selected)
        return ("\n".join(head) + "\n" + body).encode("ascii"), selected

    metadata, retained = unit(ROOTS, imports | boundary)
    inner = {name: imports[name] for name in ("before_xattr", "file_fd")}
    events, active = unit(EVENTS, inner)
    require(retained & active == SHARED and retained | active == functions.keys(),
            "changed event provider reachability")
    return metadata, events


def augment(frame, files, metadata, processes, attrs):
    rest, events = partition(metadata)
    return frame, files, rest, processes, attrs, events


def compose():
    units = parent.compose()
    require(tuple(map(digest, units)) == PARENT, "changed event_select parent")
    return augment(*units)


def compile_units(compiler, disjoint, compose, pins):
    compiler = compiler.resolve(strict=True)
    disjoint = disjoint.resolve(strict=True)
    require(digest(compiler.read_bytes()) == split.task.COMPILER and
            digest(disjoint.read_bytes()) == base.COMPILER, "wrong provider compilers")
    sources = compose()
    providers = tuple(base.compile_bridge(cc, src) for cc, src in
                      zip((compiler, *(disjoint,) * 5), sources, strict=True))
    require(sources == compose() and tuple(map(digest, providers)) == pins,
            "changed event inputs or providers")
    return sources, providers


def build_six(compiler, disjoint, output, profile, compose, pins):
    sources, compiled = compile_units(compiler, disjoint, compose, pins)
    frame, files, metadata, processes, accounting, events = sources
    output.mkdir(parents=True, exist_ok=False)
    objects = base.providers(output)
    disjoint = disjoint.resolve(strict=True)
    require(digest(objects[75].read_bytes()) == split.task.PARENT and
            base.compile_bridge(disjoint, base.BRIDGE.read_bytes()) == objects[26].read_bytes(),
            "unexpected baseline providers")
    bridge = split.compat.compose()
    (output / "bridge.hepta").write_bytes(bridge)
    objects[26].write_bytes(base.compile_bridge(disjoint, bridge))
    objects.extend(objects[75].with_name(name) for name in (
        "102-file-ops.o", "103-metadata-ops.o", "104-process-ops.o", "105-accounting-ops.o",
        "106-event-ops.o"))
    names = ("usercopy", "file-ops", "metadata-ops", "process-ops", "accounting-ops", "event-ops")
    slots = (objects[75], *objects[-5:])
    for name, src, obj, raw in zip(names, sources, slots, compiled, strict=True):
        (output / (name + ".hepta")).write_bytes(src)
        obj.write_bytes(raw)
    base.link(output, objects)
    return dict(profile=profile, native_objects=len(objects),
                full_linux_acceptance="HOLD", default_changed=False,
                usercopy=split.measure(frame), file_ops=split.measure(files),
                metadata_ops=split.measure(metadata), process_ops=split.measure(processes),
                accounting_ops=split.measure(accounting), event_ops=split.measure(events),
                sha256={p.name: digest(p.read_bytes()) for p in (
                    objects[26], objects[75], *objects[-5:], output / "guest.elf",
                    output / "guest32.elf")})


def build(compiler, disjoint, output):
    return build_six(compiler, disjoint, output, "event_ops", compose, PINS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.compiler, args.disjoint, args.output), sort_keys=True))
