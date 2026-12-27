# SPDX-License-Identifier: GPL-2.0-only
"""Specialize only the boot importer's private block-size reader."""
from hashlib import sha256

from disk_init_boot_observe import ROOT, digest, require, run
import check_disk_init_fault_stack as binding
from virtio_blk_legacy_support import elf

ORIGINAL = ROOT / "src/ext2_vfs_import.hepta"
HELPER = ROOT / "src/disk_init_import_block_size.inc.hepta"
ORIGINAL_SHA = "2ec83271d487c384a7eabc8094eab39c9fa7b1f88c52ec0413fdf71d3f3934f0"
ARCHIVED = "6e7870f5afe3b40dff5db11817b71249f9860815f1b9729391caa19ebf0d6a64"
SOURCE = "31c5c46ff8084c96cdfae5bf0fced58f1599c31233103d54e9727479d8f84950"
OBJECT = "508d608a0ee62c5dd7c87a117376693a4fd1b3768cfb26721338df5c59acb663"
IMPORT = "ext2_vfs_import"


def source():
    original = ORIGINAL.read_bytes()
    require(sha256(original).hexdigest() == ORIGINAL_SHA, "unexpected ext2 source")
    start = original.index(b"fn block_size(")
    end = original.index(b"fn inode_size(", start)
    helper = HELPER.read_bytes()
    data = original[:start] + helper + original[end:]
    require(sha256(data).hexdigest() == SOURCE, "unexpected boot block-size helper")
    return data


def compile_importer(output, disjoint, compact, archived):
    require(digest(archived) == ARCHIVED, "expected sealed importer")
    original = ORIGINAL.read_bytes()
    data = source()
    require(sha256(original).hexdigest() == ORIGINAL_SHA, "ext2 source changed")
    # Both compilers must reproduce the archive before applying the local substitution.
    for compiler in (disjoint, compact):
        compiler = compiler.resolve(strict=True)
        require(run(compiler, input=original, cwd=output, env={"PATH": ""}) == archived.read_bytes(),
                "importer rebuild differs from archive")
        raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
        require(sha256(raw).hexdigest() == OBJECT, "boot importer rebuild differs")
    prior = elf(archived.read_bytes())["sections"]
    current = elf(raw)["sections"]
    require(prior[".hia.abi"]["data"] == current[".hia.abi"]["data"] and
            prior[".rela.text"]["size"] == current[".rela.text"]["size"] == 0, "importer ABI changed")
    (output / "import-block-size.hepta").write_bytes(data)
    obj = output / "import-block-size.o"
    obj.write_bytes(raw)
    return obj


def evidence():
    return dict(source_sha256=SOURCE, object_sha256=OBJECT, original_sha256=ORIGINAL_SHA,
                archived_sha256=ARCHIVED)


def bind(output, image, symbols, component):
    archived = output / "native/025-importer.o"
    require(digest(archived) == ARCHIVED, "archived importer differs")
    if "block_size" in component:
        require(component["block_size"] == evidence() and
                (output / "import-block-size.hepta").read_bytes() == source(), "block-size profile differs")
        obj, expected = output / "import-block-size.o", OBJECT
    else:
        obj, expected = archived, ARCHIVED
    if "compact12_import" in component:
        import disk_init_compact12 as wide
        expected = wide.OBJECTS["import"]
        if "block12_import" in component:
            import disk_init_block12 as blocks
            expected = blocks.OBJECTS["import"]
        require("block_size" in component and component["admitted_object_sha256"][1] == expected,
                "unexpected compact12 importer")
        return wide.bind(output, image, symbols, component, "import")
    raw = obj.read_bytes()
    require(component["admitted_object_sha256"][1] == sha256(raw).hexdigest() == expected,
            "admitted importer differs")
    parsed = elf(raw)
    origin = symbols[IMPORT] - parsed["symbols"][IMPORT]["value"]
    body = parsed["sections"][".text"]["data"]
    require(binding.section_bytes(image, origin, len(body)) == body, "linked importer differs")
