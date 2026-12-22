#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind two independent byte-model derivatives to their complete original models.

This changes only the listed protocol geometry, names and magic values. It
does not parse HIA for predictions or execute either native subject.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Model derivation requires assertions")
ROOT=Path(__file__).resolve().parents[1]
CONTRACT={'memory': {'original_path': 'tests/default_task_workspace_memory_oracle.py', 'original_bytes': 15038, 'original_sha256': '880ade1b980ccc2b422f54e769c07a3bfd7993065bebe54b15a44e00694c335b', 'destination': 'tests/directory_workspace327_memory_reference.py', 'expected_bytes': 15038, 'expected_sha256': '777cb456de6c9dcfbe39efa14f19291ff8db352360d947d447d1d88b63bccb42', 'transformations': [('MODEL_SCHEMA = "heptakernel.default-task-workspace-memory-model.v1"', 'MODEL_SCHEMA = "heptakernel.directory-workspace327-memory-model.v1"'), ('PAYLOAD_BASE, PAYLOAD_BYTES = 0x620000, 0x100000', 'PAYLOAD_BASE, PAYLOAD_BYTES = 0x620000, 0x147000'), ('RESERVATION_BASE, RESERVATION_END = 0x61F000, 0x721000', 'RESERVATION_BASE, RESERVATION_END = 0x61F000, 0x768000'), ('RESERVATION_PAGES = 258', 'RESERVATION_PAGES = 329'), ('MAGIC = 3544417922787330888', 'MAGIC = 3552556369813195592')]}, 'mapping': {'original_path': 'tests/default_task_workspace_mapping_oracle.py', 'original_bytes': 18665, 'original_sha256': 'dd626ca35aea94afbd8ce52a681cfe53ba3f4f43ebbbcac02b36fb60bf70ef98', 'destination': 'tests/directory_workspace327_mapping_reference.py', 'expected_bytes': 18668, 'expected_sha256': '7c0ee189374097981dadc10775f83ee7d53a886d1f6472c1678746cb37ea044c', 'transformations': [('import default_task_workspace_memory_oracle as ram_model', 'import directory_workspace327_memory_reference as ram_model'), ('MODEL_SCHEMA = "heptakernel.default-task-workspace-mapping-model.v1"', 'MODEL_SCHEMA = "heptakernel.directory-workspace327-mapping-model.v1"'), ('PAYLOAD_BASE, PAYLOAD_END = 0x620000, 0x720000', 'PAYLOAD_BASE, PAYLOAD_END = 0x620000, 0x767000'), ('GUARD_BASE, GUARD_END = 0x61F000, 0x721000', 'GUARD_BASE, GUARD_END = 0x61F000, 0x768000'), ('MAGIC = 3544421199847377736', 'MAGIC = 3553400794743327560'), ('"prepare": "native_default_task_workspace_mapping_prepare"', '"prepare": "native_directory_workspace327_mapping_prepare"'), ('"check": "native_default_task_workspace_mapping_check"', '"check": "native_directory_workspace327_mapping_check"'), ('MAGIC, 1, RECORD_BYTES, INPUT_BYTES, 2, 6, TABLE_WORDS, 256,', 'MAGIC, 1, RECORD_BYTES, INPUT_BYTES, 2, 6, TABLE_WORDS, 327,'), ('INITIAL_IMAGE_BYTES, 128, RAMWORK_BYTES, 32, 288,', 'INITIAL_IMAGE_BYTES, 128, RAMWORK_BYTES, 32, 359,'), ('HIA flat-index branch. The six-table body is never truncated to the 256', 'HIA flat-index branch. The six-table body is never truncated to the 327'), ('"native_default_task_workspace_check", status, detail', '"native_directory_workspace327_check", status, detail')]}}
def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(kind,original):
    item=CONTRACT[kind]
    assert identity(original)==dict(bytes=item['original_bytes'],sha256=item['original_sha256'])
    raw=original
    for before,after in item['transformations']:
        before,after=before.encode(),after.encode()
        assert raw.count(before)==1,(kind,before)
        raw=raw.replace(before,after)
    return raw
def inverse(kind,raw):
    for before,after in reversed(CONTRACT[kind]['transformations']):
        before,after=before.encode(),after.encode()
        assert raw.count(after)==1,(kind,after)
        raw=raw.replace(after,before)
    return raw
def check():
    result={}
    for kind,item in CONTRACT.items():
        original=(ROOT/item['original_path']).read_bytes()
        raw=(ROOT/item['destination']).read_bytes()
        assert raw==derive(kind,original) and inverse(kind,raw)==original
        assert identity(raw)==dict(bytes=item['expected_bytes'],sha256=item['expected_sha256'])
        old=ast.parse(original);new=ast.parse(raw)
        old_names=[n.name for n in old.body if isinstance(n,ast.FunctionDef)]
        new_names=[n.name for n in new.body if isinstance(n,ast.FunctionDef)]
        assert old_names==new_names
        result[kind]=dict(original_path=item['original_path'],original=identity(original),
            destination=item['destination'],derived=identity(raw),transformations=[list(pair) for pair in item['transformations']],
            function_inventory=old_names,complete_source_inverse_equal=True,
            native_code_translated_for_expectations=False,native_subject_calls=0)
    return result
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--write',action='store_true');args=parser.parse_args()
    if args.write:
        for kind,item in CONTRACT.items():(ROOT/item['destination']).write_bytes(derive(kind,(ROOT/item['original_path']).read_bytes()))
    print(json.dumps(check(),sort_keys=True,indent=2))
if __name__=='__main__':main()
