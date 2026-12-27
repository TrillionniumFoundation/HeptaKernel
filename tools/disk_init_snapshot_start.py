# SPDX-License-Identifier: GPL-2.0-only
"""Split the HIA virtio initialization path before starting the disk snapshot."""
from hashlib import sha256
import json
import re
import struct

import disk_init_snapshot_import as reader
from disk_init_boot_observe import COMPILER, ROOT, digest, require, run
from virtio_blk_legacy_support import elf

START = ROOT / "src/disk_init_virtio_start.inc.hepta"
START_SHA = "30279487e67fbf9314d84860e27b289f12bb0c8c8b500be7ae8c271e47e8e959"
STAGES = ("snapshot_probe", "snapshot_negotiate", "snapshot_activate")
EFFECTS = " -> (u64) effects(privilege,atomic,read,write,trap)"


def split_initialize(data):
    require(digest(START) == START_SHA and data == reader.source(True), "snapshot inputs changed")
    text = data.decode()
    before, body = text.split("fn initialize()")
    body, after = body.split("fn request_admit(")
    probe, rest = body.split("block reset(b6_io:u64)\n")
    reset, rest = rest.split("block queue(b13_io:u64)\n")
    queue, rest = rest.split("block busy()\n")
    refusals, rest = rest.split("block device_unsupported()\n")
    unsupported, error = rest.split("block device_error()\n")
    require(probe.endswith("  branch b5_v93 reset(b5_io) io_error()\n") and
            reset.endswith("  branch b12_v142 queue(b12_io) device_error()\n") and
            error.endswith("end\n"), "driver transitions differ")
    # Only the success continuations cross a new HIA function boundary.
    # The BAR check restricts the port to [256,65508]. All discover
    # refusals return full-width negative codes unchanged through fail().
    identify = ("fn snapshot_probe()" + probe.replace("reset(b5_io)", "found(b5_io)") +
                "block found(port:u64)\n  ret(port)\nblock busy()\n" + refusals + "end\n")
    configure = ("fn snapshot_negotiate(b6_io:u64)" + EFFECTS + " entry(reset)\nblock reset(b6_io:u64)\n" +
                 reset.replace("queue(b12_io)", "negotiated()") +
                 'block negotiated()\n  complete:u64 = const() {"value":0}\n  ret(complete)\n' +
                 "block device_error()\n" + error)
    activate = ("fn snapshot_activate(b13_io:u64)" + EFFECTS + " entry(queue)\nblock queue(b13_io:u64)\n" +
                queue + "block device_unsupported()\n" + unsupported + "block device_error()\n" + error)
    return (before + START.read_text() + identify + configure + activate + "fn request_admit(" + after).encode()


def source():
    return split_initialize(reader.source(True))


ORIGINAL = "6a8e93fa1a54ef4d53d5938302f2c173974556174769e08a2dbc590d8073cb83"
SOURCE = "6694254b900cb7e34037745ecffa5b8459a3db02d489dfcb1b4aa0f04f2d4677"
RAW = "62e2c87bee1d3e4dcfb9944314ed2a5ce17ad6ad14ee4831a503fc0c191abd86"
OBJECT = "8027afa318120792ea2617689026c73a603d405dcac19e438ff3d330ec751391"


def inventory(data, raw, public=reader.VIEWS):
    import shutil
    import compact_frames
    obj = elf(raw)
    text = obj["sections"][".text"]["data"]
    instructions = compact_frames.decode(text, 0, shutil.which("objdump"))
    names = [name.decode() for name in re.findall(rb"^fn (\w+)\(", data, re.M)] + ["wrapper"]
    starts = [pc for pc in instructions if text.startswith(bytes.fromhex("554889e54881ec"), pc)]
    require(len(starts) == len(names) == len(set(names)) and starts[0] == 0 and
            starts[-1] == obj["symbols"][public]["value"], "snapshot function map changed")
    by_pc = dict(zip(starts, names, strict=True))
    normalized, calls, sizes = {}, {}, {}
    for name, start, end in zip(names, starts, starts[1:] + [len(text)], strict=True):
        code = bytearray(text[start:end])
        size = struct.unpack_from("<I", code, 7)[0]
        if code[15:18] == bytes.fromhex("4881ec"):
            require(size == 4096, "noncanonical page probe")
            size += struct.unpack_from("<I", code, 18)[0]
        sizes[name] = size
        calls[name] = []
        for pc, ins in instructions.items():
            if start <= pc < end and ins.operation == "call":
                require(ins.raw[:1] == b"\xe8" and len(ins.raw) == 5, "indirect snapshot call")
                target = ins.following + struct.unpack_from("<i", ins.raw, 1)[0]
                require(target in by_pc, "call outside snapshot functions")
                calls[name].append((ins.following, by_pc[target]))
                code[pc - start + 1:pc - start + 5] = bytes(4)
        normalized[name] = (bytes(code), [(after - start, callee) for after, callee in calls[name]])
    # Every direct HIA call must appear in order and exactly once.
    for item in data.decode().split("\nfn ")[1:]:
        name = item.split("(", 1)[0]
        targets = re.findall(r' = call\([^\n]*"function":"(\w+)"', item)
        require(targets == [callee for _, callee in calls[name]], "snapshot call graph differs in " + name)
    require([callee for _, callee in calls["wrapper"]] == ["f0"], "snapshot public target changed")
    return normalized, calls, sizes, dict(zip(names, starts, strict=True)), len(instructions)


def compare(original, current):
    require(sha256(original).hexdigest() == ORIGINAL, "snapshot predecessor differs")
    before, _, old, _, _ = inventory(reader.source(True), original)
    after, calls, sizes, starts, count = inventory(source(), current)
    require(set(after) == set(before).union(STAGES) and
            all(before[name] == after[name] for name in before if name != "initialize"),
            "changed snapshot or driver outside initialization")
    ordered = ("initialize", *STAGES)
    require(old["initialize"] == 4608 and [sizes[k] for k in ordered] == [752, 2288, 1520, 2048] and
            tuple(target for _, target in calls["initialize"]) == STAGES, "unexpected stage layout")
    sites = {}
    for name in (*ordered, "disk_init_read_snapshot"):
        returns = [pc for entries in calls.values() for pc, target in entries if target == name]
        require(len(returns) == 1, "ambiguous stage call")
        sites[name] = [starts[name], returns[0]]
    require(sha256(current).hexdigest() == OBJECT, "snapshot object changed")
    return dict(instructions=count, calls=sum(map(len, calls.values())), unchanged_functions=len(before)-1,
                previous_frame=old["initialize"], frames={name: sizes[name] for name in ordered}, sites=sites)


def compile_owner(output, compiler, predecessor, *, writer=None):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == COMPILER and digest(predecessor) == ORIGINAL, "unexpected snapshot inputs")
    data = source()
    require(sha256(data).hexdigest() == SOURCE, "snapshot startup source differs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == RAW and raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            source() == data and digest(compiler) == COMPILER, "unstable snapshot compilation")
    obj = reader.alias(output, raw, "snapshot-start", reader.VIEWS, writer=writer)
    proof = compare(predecessor.read_bytes(), obj.read_bytes())
    (output / "snapshot-start.hepta").write_bytes(data)
    (output / "snapshot-start.json").write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
    verified(output, evidence())
    return obj


PROOF = "637ae308861348d8af4d2f796b1358d67d3842b3e0d4f504544cf49db92dded7"
FILES = {"snapshot-import.o": ORIGINAL, "snapshot-start.hepta": SOURCE, "snapshot-start.raw.o": RAW,
         "snapshot-start.o": OBJECT, "snapshot-start.json": PROOF}


def evidence():
    return dict(previous_sha256=ORIGINAL, source_sha256=SOURCE, start_sha256=START_SHA,
                compiler_sha256=COMPILER, raw_sha256=RAW, object_sha256=OBJECT, proof_sha256=PROOF)


def verified(build, record):
    require(record == evidence(), "snapshot startup evidence changed")
    for name, pinned in FILES.items():
        require(digest(build / name) == pinned, "snapshot startup input differs: " + name)
    require((build / "snapshot-start.hepta").read_bytes() == source(), "startup composition changed")
    return (build / "snapshot-start.o").read_bytes(), json.loads((build / "snapshot-start.json").read_bytes())


def bind(build, image, symbols, record):
    obj, proof = verified(build, record["snapshot_start"])
    return bind_object(obj, proof, image, symbols, record)


def bind_object(obj, proof, image, symbols, record):
    parsed = elf(obj)
    origin = symbols[reader.VIEWS] - parsed["symbols"][reader.VIEWS]["value"]
    text = parsed["sections"][".text"]["data"]
    require(reader.binding.section_bytes(image, origin, len(text)) == text, "linked snapshot changed")
    sites = proof["sites"]
    require([record["snapshot_offset"], record["snapshot_return"]] == sites["disk_init_read_snapshot"],
            "snapshot private call moved")
    result = {}
    for name in ("initialize", *STAGES):
        site, after = sites[name]
        result[name + "_entry"] = origin + site
        result[name + "_return"] = origin + after
    require(not symbols.keys() & result.keys(), "startup markers shadow a symbol")
    return result
