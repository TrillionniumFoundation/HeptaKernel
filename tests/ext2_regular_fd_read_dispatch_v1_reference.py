#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary read/pread routing through the retained FD surface.

The new branch composes published typed-read and frozen seek/metadata/lifecycle
models. No prior module or expected value is rebound. Argument 32 stays opaque;
there is no usercopy, physical lifetime, default-runtime or native credit.
"""
from __future__ import annotations
import sys
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import ext2_regular_fd_seek_owner_v1_reference as previous
import ext2_regular_read_owner_v1_reference as reader
import ext2_dir_fd_stat_owner_v1_enumeration_reference as directory
owner=previous.owner
MASK,CONTEXT,OUTPUT=previous.MASK,previous.CONTEXT,previous.OUTPUT
INIT,OPEN,DISPATCH,REGULAR_OPEN=previous.EXPORTS
EXPORTS=previous.EXPORTS
READ_NUMBERS=(0,17)
LIFECYCLE_NUMBERS=(3,32,33,292)
OTHER_KNOWN_NUMBERS=(8,217,1,18,19,20,77,5,72)
bound=previous.bound
regular_context=previous.regular_context
request=reader.request

def route(number):
    """Full-width selector, used only after lifecycle operations are handled."""
    assert type(number) is int and 0<=number<=MASK
    if number in READ_NUMBERS:return 1
    if number in OTHER_KNOWN_NUMBERS:return 2
    return 0

def oracle(exported,image,before_context,before_output,*,linear_return=None,linear_payload=None):
    assert exported in EXPORTS
    retained=lambda:previous.oracle(exported,image,before_context,before_output,
        linear_return=linear_return,linear_payload=linear_payload)
    if exported!=DISPATCH:return retained()
    if len(before_context)!=CONTEXT or len(before_output)!=OUTPUT:
        return -22&MASK,before_context,before_output
    if not bound(before_context):return -5&MASK,before_context,before_output
    number=owner.get(before_context)
    if number in LIFECYCLE_NUMBERS:return retained()
    if number in READ_NUMBERS:
        return reader.oracle(image,before_context,before_output)
    return retained()

def expected(row):
    return oracle(row["exported"],row["image"],row["context"],row["output"],
        linear_return=row.get("linear_return"),linear_payload=row.get("linear_payload"))

def graph_expected(exported,image,context,system,output,*,linear_return=None,linear_payload=None):
    """Four ordinary allocations; existing directory protocol remains separate."""
    if exported in EXPORTS:
        if len(context)==CONTEXT:directory.owner_phase_allowed(context)
        code,next_context,next_output=oracle(exported,image,context,output,
            linear_return=linear_return,linear_payload=linear_payload)
        return code,(image,next_context,system,next_output)
    assert exported in (directory.PROBE,directory.REPLAY)
    return directory.expected(exported,image,context,system,output,
        linear_return=linear_return,linear_payload=linear_payload)

def expected_row(row):
    return graph_expected(row["exported"],*row["input"],
        linear_return=row.get("linear_return"),linear_payload=row.get("linear_payload"))

def binding():
    assert reader.previous is previous and reader.owner is owner
    assert previous.previous.previous is directory.stat_model
    assert directory.fd is owner and directory.enum_model.fd is owner
    assert oracle.__globals__ is globals()
    assert previous.oracle.__globals__ is vars(previous)
    assert reader.oracle.__globals__ is vars(reader)
    return dict(exports=list(EXPORTS),read_numbers=list(READ_NUMBERS),
        lifecycle_before_selector=list(LIFECYCLE_NUMBERS),
        retained_known_numbers=list(OTHER_KNOWN_NUMBERS),
        full_u64_number=True,negative_pread_before_fd_and_kind=True,
        outer_shape_and_bound_first=True,existing_oracle_globals_modified=False,
        ordinary_buffers_only=True,actual_native_calls=0,new_hia_compilers=0,new_guests=0)
