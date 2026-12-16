#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the unchanged Linux mmap-hint scalar through the fixed shared gate."""
from pathlib import Path
import hashlib
import importlib.util
import sys

sys.dont_write_bytecode = True
_shared_path = Path(__file__).resolve().parent / "hia_linux_scalar_compile.py"
if _shared_path.is_symlink() or not _shared_path.is_file():
    raise SystemExit("regular shared checker source required")
_shared_raw = _shared_path.read_bytes()
if hashlib.sha256(_shared_raw).hexdigest() != "18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd":
    raise SystemExit("frozen shared checker source changed")
_shared_spec = importlib.util.spec_from_file_location("hia_linux_scalar_compile", _shared_path)
if _shared_spec is None:
    raise SystemExit("shared checker module specification")
shared = importlib.util.module_from_spec(_shared_spec)
sys.modules[_shared_spec.name] = shared
exec(compile(_shared_raw, str(_shared_path), "exec", dont_inherit=True), shared.__dict__)

COMPONENT = shared.FrozenComponent(
    stem="linux_mmap_hint",
    source_bytes=939,
    source_sha256="2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf",
    source_blob="4c1644ffc0dea50761d194ef644d7aef083ef14c",
    abi_blob="59119cf814c28d2df2acdad863fc2777570b0a1b",
    proof_blob="7135418b9768514078b0b184aa93a60ed15f5691",
    author_blob="0918b42e413743c087257f92661b9dca27bb8835",
    doc_blob="c6c547dbff76f95766020d8915250a31daee58b5",
    export="native_linux_round_hint_to_min",
    arity=2,
    structure=shared.SourceStructure(
        functions=1, blocks=4, value_instructions=8, terminators=4,
        maximum_source_path_instructions=11),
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
