#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the unchanged Linux data-limit scalar through the fixed shared gate."""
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
    stem="linux_data_rlimit",
    source_bytes=1020,
    source_sha256="e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
    source_blob="cf52520d9009ef40ffa6ebae8b4021a3a642f270",
    abi_blob="fc6c86ad6656d093cadca9bbce75b5b03971b1d4",
    proof_blob="a773d247009bab0d0cc9129f7dfb80a7a1ff8145",
    author_blob="49712a0effe7d9109aa0a2d17bde2c52c1113634",
    doc_blob="c20d167332e07a7569674203455d00f1c33fa484",
    export="native_linux_check_data_rlimit",
    arity=5,
    structure=shared.SourceStructure(
        functions=1, blocks=4, value_instructions=8, terminators=4,
        maximum_source_path_instructions=10),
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
