#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link disk-init admission groups and the combined compatibility providers in HIA."""
import argparse
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_graph_link as graph
from disk_init_boot_observe import require


def exercise(directory, compiler, image):
    writer = graph.compile_writer(directory, compiler)
    report = json.loads((image / "report.json").read_bytes())
    groups = objects = relocations = 0
    for bundle in sorted(image.rglob("bundle.bin")):
        if not (bundle.parent / "gate.o").is_file():
            continue
        bodies = graph.decode(bundle.read_bytes())
        reference, = (bundle.parent / "linked").glob("*.so")
        path = directory / (str(groups) + "-" + reference.name)
        result = graph.produce(writer, bodies, path, group=True, export=reference.stem)
        previous, actual = graph.elf(reference.read_bytes()), graph.elf(path.read_bytes())
        old, new = previous["sections"][".text"], actual["sections"][".text"]
        require(old["data"] == new["data"], "admitted text bytes changed")
        for name, symbol in actual["symbols"].items():
            original = previous["symbols"][name]
            require(original["value"] - old["address"] == symbol["value"] - new["address"]
                    and original["size"] == symbol["size"], "admission symbol position")
        if "graph_link" in report:
            require(reference.read_bytes() == path.read_bytes(), "graph file reproduction")
        groups += 1
        objects += len(bodies)
        relocations += sum(len(row["relocations"]) for row in result["bindings"])
    require(groups > 0, "no admission groups")
    linked = report["kernel_link"]
    providers = graph.kernel.names_to_objects(image, linked["names"])[3:]
    output = directory / "providers.so"
    result = graph.produce(writer, providers, output, group=False)
    require([row["object_sha256"] for row in result["bindings"]] == linked["object_sha256"][3:],
            "provider order changed")
    guest = graph.elf((image / "guest.elf").read_bytes())
    host = graph.elf(output.read_bytes())
    body = host["sections"][".text"]["data"]
    require(guest["sections"][".text"]["data"].endswith(body), "host and guest provider text differs")
    if "graph_link" in report:
        require((image.parent / "providers.so").read_bytes() == output.read_bytes(), "provider file reproduction")
    return dict(status="PASS", groups=groups, group_objects=objects, group_relocations=relocations,
                providers=len(providers), exports=len(host["symbols"]), common_text_bytes=len(body),
                provider_relocations=sum(len(row["relocations"]) for row in result["bindings"]),
                host_sha256=result["shared_sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(exercise(Path(tmp), args.disjoint_compiler, args.image), sort_keys=True))
