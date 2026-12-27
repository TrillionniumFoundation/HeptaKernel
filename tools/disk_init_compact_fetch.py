# SPDX-License-Identifier: GPL-2.0-only
"""Reframe the pinned HIA /bin/init fetch caller, preserving both parser calls."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
import compact_frames

ORIGINAL = ROOT / "src/disk_init_exec_fetch.hepta"
ORIGINAL_SHA = "ea3750f39dc88b7e567e8518241334800e40f492c11cf89e06c51d3af67df5f4"
ARCHIVED = "c27b350cdd6e091556b1eddfc8bb6058ec4c258d7ccff62b4de4d436a41a274c"
SOURCE = "390fdcc5f7e96fb76abcb3ea1ce7b344c3a63a55aa9686d94d8ada4b8f77ad52"
OBJECT = "e0d16fc820513f7cbf0e781302689d443ba4089b1b4bfd029dafdebc32cba601"
PARSER_SHA = "b48750976701efae68bd40caafbd8286a85cea03567b3abfd2c2532e823dd290"
SYMBOL = "native_disk_init_exec_fetch"
PARSER = "native_disk_exec_parser"


def source():
    original = ORIGINAL.read_bytes()
    require(sha256(original).hexdigest() == ORIGINAL_SHA, "fetch source changed")
    data = original.replace(b".disjoint.v1", b".compact.v1", 1)
    require(sha256(data).hexdigest() == SOURCE, "unexpected compact fetch source")
    return data


def compile_fetch(output, disjoint, compact, archived):
    require(digest(archived) == ARCHIVED, "expected archived exec fetch")
    original, data = ORIGINAL.read_bytes(), source()
    for compiler in (disjoint, compact):
        require(run(compiler.resolve(), input=original, cwd=output, env={"PATH": ""}) == archived.read_bytes(),
                "exec fetch rebuild differs from archive")
    raw = run(compact.resolve(), input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compact.resolve(), input=data, cwd=output, env={"PATH": ""}), "compact fetch changed")
    frames = compact_frames.compare(raw, archived.read_bytes(), data)
    calls = [(row["caller"], row["target"]) for row in frames["current"]["external_calls"]]
    require(frames["ordinary_metadata_identical"] and calls == [("fetch_stat", PARSER), ("fetch_read", PARSER)],
            "fetch parser graph changed")
    (output / "compact-fetch-frames.json").write_text(json.dumps(frames, sort_keys=True, indent=2) + "\n")
    (output / "compact-fetch.hepta").write_bytes(data)
    obj = output / "compact-fetch.o"
    obj.write_bytes(raw)
    return obj


def evidence(*, parser=PARSER_SHA):
    return dict(source_sha256=SOURCE, object_sha256=OBJECT, original_sha256=ORIGINAL_SHA,
                archived_sha256=ARCHIVED, parser_sha256=parser)


def bind(output, image, symbols, component):
    archived = output / "native/077-exec-fetch.o"
    require(digest(archived) == ARCHIVED and digest(output / "native/027-parser.o") == PARSER_SHA,
            "archived fetch inputs differ")
    parser = PARSER_SHA
    if "compact14_parser" in component:
        import disk_init_compact14 as deep
        require("compact_fetch" in component, "missing parser caller")
        deep.bind(output, image, symbols, component, "parser")
        parser = deep.OBJECTS["parser"]
        if "block14_parser" in component:
            import disk_init_block14 as blocks
            parser = blocks.OBJECTS["parser"]
    if "compact_fetch" in component:
        require(component["compact_fetch"] == evidence(parser=parser) and (output / "compact-fetch.hepta").read_bytes() == source(),
                "fetch profile differs")
        obj, expected = output / "compact-fetch.o", OBJECT
    else:
        obj, expected = archived, ARCHIVED
    raw = obj.read_bytes()
    require(component["admitted_object_sha256"][2:4] == [expected, parser] and
            sha256(raw).hexdigest() == expected, "admitted fetch differs")
    parsed = compact_frames.elf(raw)
    origin = symbols[SYMBOL] - parsed["symbols"][SYMBOL]["value"]
    body = bytearray(parsed["sections"][".text"]["data"])
    calls = list(struct.iter_unpack("<QQq", parsed["sections"][".rela.text"]["data"]))
    require(len(calls) == 2, "fetch relocation count differs")
    returns = []
    for offset, info, addend in calls:
        require(info & 0xffffffff == 4 and parsed["records"][info >> 32]["name"] == PARSER and
                addend == -4 and body[offset - 1:offset + 4] == b"\xe8" + bytes(4), "fetch relocation differs")
        target = origin + offset + 4
        struct.pack_into("<i", body, offset, symbols[PARSER] - target)
        returns.append(target)
    require(binding.section_bytes(image, origin, len(body)) == body, "linked fetch differs")
    return returns
