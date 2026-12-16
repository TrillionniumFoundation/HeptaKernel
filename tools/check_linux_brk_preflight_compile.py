#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the frozen Linux brk early-decision scalar through the fixed shared gate."""
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_linux_scalar_compile as shared

COMPONENT = shared.FrozenComponent(
    stem="linux_brk_preflight",
    source_bytes=1290,
    source_sha256="782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017",
    source_blob="b7ef6e9beac48ca595e5af6aeb5d134f093c6a98",
    abi_blob="62a6038371eebe92ae9b91b34840cb297b3d9a24",
    proof_blob="f35a96c546079cce30953221b7b6509d1c2a7617",
    author_blob="6573cf946d42aa07dda2676314fcc71a2951f2c2",
    doc_blob="a899ce51f39815950c38b8f04b16045076f4d3b4",
    export="native_linux_brk_preflight",
    arity=6,
    structure=shared.SourceStructure(
        functions=1, blocks=5, value_instructions=9, terminators=5,
        maximum_source_path_instructions=12),
)
ROOT = shared.ROOT
if Path(__file__).resolve() != ROOT / COMPONENT.wrapper:
    raise SystemExit("component wrapper source path")
SCHEMA = COMPONENT.schema
EXPORT = COMPONENT.export
SOURCE = COMPONENT.source
ABI = COMPONENT.abi
PROOF = COMPONENT.proof
SOURCE_SHA = COMPONENT.source_sha256
COMPILER_SHA = shared.COMPILER_SHA
LINUX_COMMIT = shared.LINUX_COMMIT
FROZEN = COMPONENT.frozen_inputs()
SOURCE_PATHS = shared.source_relative_paths(COMPONENT)

identity = shared.identity
inventory_tree = shared.inventory_tree
file_bytes = shared.file_bytes
parse_elf = shared.parse_elf


def source_paths():
    return shared.source_paths(COMPONENT)


def source_binding():
    return shared.source_binding(COMPONENT)


def inspect_object(raw):
    return shared.inspect_object(raw, COMPONENT)


def inspect_link(original, raw):
    return shared.inspect_link(original, raw, COMPONENT)


def build(output, scalar_directory, report):
    return shared.build(output, scalar_directory, report, component=COMPONENT)


def main():
    return shared.main(COMPONENT)


if __name__ == "__main__":
    raise SystemExit(main())
