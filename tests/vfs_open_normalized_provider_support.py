#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact selected-source binding for the normalized resident open owner."""
from __future__ import annotations
import hashlib
from pathlib import Path
import re
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized open selection requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import author_x86_vfs_open_normalized as author
import vfs_open_syscall_support as predecessor
SOURCE=author.SOURCE
ABI=author.ABI
PREDECESSOR=author.PREDECESSOR
OBJECT_SHA256='469a6cbad7fe1f659d8cc383cb4c7f3c51851ca8c3028e4530e633e6dfff9e3d'


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def binding():
    selected=author.check()
    frozen=predecessor.binding()
    assert frozen['source_sha256']==author.PREDECESSOR_SHA256
    source=SOURCE.read_text()
    tail,record=predecessor.adapters()
    assert source.count(predecessor.MARKER)==1
    assert source[source.index(predecessor.MARKER):]==tail
    record.update(source_sha256=selected['source_sha256'],
        source_bytes=len(source.encode()),functions=len(predecessor.bodies(source)),
        blocks=len(re.findall(r'^block ',source,re.M)),
        operation_and_terminator_lines=len(re.findall(r'^  ',source,re.M)),
        selected_profile='heptakernel.normalized-open-selection.v1',
        normalized_contract=selected,normalized_abi=identity(ABI),
        frozen_predecessor_binding=frozen,
        prior_execution_credit_transferred=False)
    assert record['functions']<128 and record['blocks']<1536
    assert record['operation_and_terminator_lines']<8192 and record['source_bytes']<1048576
    return record
