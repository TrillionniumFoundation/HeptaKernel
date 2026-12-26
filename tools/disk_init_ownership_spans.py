# SPDX-License-Identifier: GPL-2.0-only
"""Bind bounded metadata scans to the anonymous page ownership provider."""
from hashlib import sha256
import json
import struct

from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_compact14 as deep
import compact_frames as frames

PART = ROOT / "src/disk_init_ownership_spans.inc.hepta"
PART_SHA = "1fd86e13fc5680f1087fad59008c57f2ddb9bdcf91e3ce1242abd5531a60b785"
SOURCE = "0347a8d80b7847e4c4f8e94188ce95355b27948c67e473d289581dc3f57aeb6a"
OBJECT = "0ab3a0b0bc42e9360804c22075fc4c8894f424f470c12f0a221aacbc69aaa323"
WIDE = "edd263884efd621162bdf99d0d77ade2c74f341905f1f2a6b7d3941d9cfb7d4d"
ENTRIES = {
    "f4": (0x5736, 608), "span_header": (0x5b50, 1088), "span_extent": (0x625c, 816),
    "span_record": (0x6790, 944), "span_counts": (0x6d39, 816), "span_bitmap": (0x71f5, 928),
    "span_disjoint": (0x779c, 1008),
}
RETURNS = (0xa31, 0x14cc, 0x1723)


def evidence():
    return dict(source_sha256=SOURCE, object_sha256=OBJECT, scan_sha256=PART_SHA,
                previous_sha256=deep.OBJECTS["ownership"], ordinary_sha256=WIDE,
                compiler_sha256=deep.COMPILER, private_frame_reduction_bytes=336,
                export_frame_reduction_bytes=48, previous_scan_frame_bytes=9136, largest_scan_frame_bytes=1088)


def source():
    _, original = deep.source("ownership")
    data = PART.read_bytes()
    require(sha256(data).hexdigest() == PART_SHA and original.count(b"fn f4(") == original.count(b"fn f5(") == 1,
            "ownership metadata scan source differs")
    updated = original[:original.index(b"fn f4(")] + data + original[original.index(b"fn f5("):]
    require(sha256(updated).hexdigest() == SOURCE, "ownership scan composition differs")
    return updated


def compile_provider(output, compiler, previous):
    compiler = compiler.resolve(strict=True)
    require(digest(compiler) == deep.COMPILER and digest(previous) == deep.OBJECTS["ownership"],
            "unexpected ownership predecessor")
    data = source()
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    ordinary = run(compiler, input=data.replace(b".compact14.v1", b".link-views.v1", 1), cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and sha256(ordinary).hexdigest() == WIDE and
            raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == deep.COMPILER and data == source(), "ownership scan rebuild differs")
    checked = frames.compare(raw, ordinary, data, slots=14)
    before = frames.inspect(previous.read_bytes(), deep.source("ownership")[1], compact=True, slots=14)
    current = checked["current"]
    require(checked["ordinary_metadata_identical"] and not current["external_calls"] and
            frames.elf(raw)["sections"][".hia.abi"]["data"] ==
            frames.elf(previous.read_bytes())["sections"][".hia.abi"]["data"], "ownership ABI changed")
    peak = {row["name"]: row["frame_bytes"] for row in before["functions"]}
    require(peak.pop("f4") == 9136 and current["functions"][0]["frame_bytes"] == 3856 and
            {row["name"]: row["frame_bytes"] for row in current["functions"] if row["name"] not in ENTRIES} == peak
            and {row["name"]: (row["start"], row["frame_bytes"]) for row in current["functions"]
                 if row["name"] in ENTRIES} == ENTRIES, "ownership frame inventory changed")
    require(tuple(row["at"] + 5 for row in current["direct_calls"] if row["target"] == "f4") == RETURNS,
            "metadata check call sites changed")
    (output / "ownership-spans.json").write_text(json.dumps(checked, sort_keys=True, indent=2) + "\n")
    (output / "ownership-spans.hepta").write_bytes(data)
    (output / "ownership-spans.ordinary.o").write_bytes(ordinary)
    obj = output / "ownership-spans.o"
    obj.write_bytes(raw)
    return obj


def bind_inputs(output, component):
    require(component["compact14_ownership"] == evidence() and
            digest(output / "compact14-ownership.o") == deep.OBJECTS["ownership"] and
            digest(output / "ownership-spans.ordinary.o") == WIDE and
            (output / "ownership-spans.hepta").read_bytes() == source(), "ownership scan profile differs")
    raw = (output / "ownership-spans.o").read_bytes()
    require(sha256(raw).hexdigest() == OBJECT, "ownership scan object differs")
    text = frames.elf(raw)["sections"][".text"]["data"]
    for end in RETURNS:
        require(text[end - 5] == 0xe8 and end + struct.unpack_from("<i", text, end - 4)[0] == ENTRIES["f4"][0],
                "metadata check target changed")
    return raw
