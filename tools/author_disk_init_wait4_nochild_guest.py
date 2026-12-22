#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain every original default guest observation for the syscall61 workload."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
ORIGINAL=ROOT/'tests/disk_init_runtime_support.py'
TARGET=ROOT/'tests/disk_init_wait4_nochild_guest_oracle.py'
ORIGINAL_BYTES=76631
ORIGINAL_SHA='3938d093adcbfe1ebda877bfd35b3ede0cf8c77bd83f99bdc5df43c6ee485328'
MARKER=b'# BEGIN PINNED ORIGINAL OBSERVER DERIVATION\n'
EDITS=(('wanted=expected_calls(fixture) if positive else []',
        'wanted=wait4_expected_calls(fixture) if positive else []'),
       ('persistent_cycles=len(wanted)//22,','persistent_cycles=1 if wanted else 0,'))
sha=lambda raw:hashlib.sha256(raw).hexdigest()


def rendered():
    raw=ORIGINAL.read_bytes();assert len(raw)==ORIGINAL_BYTES and sha(raw)==ORIGINAL_SHA
    text=raw.decode();functions=[ast.get_source_segment(text,n) for n in ast.parse(text).body
                                if isinstance(n,ast.FunctionDef) and n.name=='observe']
    assert len(functions)==1
    original=functions[0];result=original
    for before,after in EDITS:
        assert result.count(before)==1;result=result.replace(before,after,1)
    inverse=result
    for before,after in reversed(EDITS):
        assert inverse.count(after)==1;inverse=inverse.replace(after,before,1)
    assert inverse==original
    # No assert/require statement is removed or changed by either adaptation.
    conditions=lambda source:[ast.dump(n,include_attributes=False) for n in ast.walk(ast.parse(source))
                              if isinstance(n,ast.Assert)]
    assert conditions(result)==conditions(original)
    return (result+'\n').encode(),dict(original_bytes=len(raw),original_sha256=sha(raw),
        complete_original_observe_sha256=sha(original.encode()),complete_original_inverse=True,
        changed_dependencies=['expected_calls to independent wait4_expected_calls'],
        claim_corrections=['one nonrepeating plan cycle'],all_original_assertions_unchanged=True,
        original_assertion_count=len(conditions(original)),source_only=True,guest_executions=0)


def check():
    expected,receipt=rendered();raw=TARGET.read_bytes();assert raw.count(MARKER)==1
    prefix,body=raw.split(MARKER);assert body==expected
    receipt.update(target_sha256=sha(raw),new_oracle_prefix_sha256=sha(prefix),target_bytes=len(raw))
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--write',action='store_true');a=p.parse_args()
    if a.write:
        expected,_=rendered();raw=TARGET.read_bytes();assert raw.count(MARKER)==1
        TARGET.write_bytes(raw.split(MARKER)[0]+MARKER+expected)
    print(json.dumps(check(),sort_keys=True,indent=2))


if __name__=='__main__':main()
