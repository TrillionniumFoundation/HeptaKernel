#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""F_SETFD changes determine which descriptors survive the unchanged real ELF."""
from __future__ import annotations
import guest_file_exec_scenario as original
from test_guest_open_native import words

HIGH=0xaabbccdd00000000
U64=(1<<64)-1


def row(kind,fd,command,argument=0,wanted=0):
    return(kind,72,fd,command,argument,0,wanted,b'')


def prefix(image):
    result=[]
    for case in original.prefix(image):
        kind,nr,a,b,c,d,wanted,payload=case
        if kind=='open'and wanted in(1,3,5):c&=~original.CLO
        if kind=='open'and wanted==4:c|=original.CLO
        result.append((kind,nr,a,b,c,d,wanted,payload))
        if kind=='open'and wanted in(1,3,5):
            result.extend((row('setfd',HIGH|wanted,HIGH|2,HIGH|1),row('fcntl',wanted,1,wanted=1)))
        if kind=='dup'and wanted==2:
            result.extend((row('fcntl',2,1),row('setfd',2,2,1),row('fcntl',2,1,wanted=1),
                row('setfd',HIGH|2,HIGH|2,HIGH),row('fcntl',2,1)))
        if kind=='open'and wanted==4:
            result.extend((row('fcntl',4,1,wanted=1),row('setfd',HIGH|4,HIGH|2,HIGH|2),row('fcntl',4,1)))
    assert len(result)==37
    return result


def advance(model,case):
    kind,nr,a,b,c,d,wanted,payload=case
    if kind=='setfd':
        fd=a&0xffffffff
        assert b&0xffffffff==2 and fd<8 and model.fds[fd][1]is not None and wanted==0
        model.fds[fd][2]=bool(c&1)
    else:original.advance(model,case)


def history(image):
    model=original.Model();result=[];generation=1;active=0
    for phase,case in enumerate(prefix(image)):
        before=original.encode(model,generation,active);advance(model,case)
        result.append(dict(phase=phase,case=case,before=before,after=original.encode(model,generation,active)))
    assert model.encode()==original.before_exec(image).encode()
    # Actual exec is terminal for the old image. This independent operation is
    # only the expected-state model; the guest executes the native publisher.
    original.close_exec(model);generation=2;active=1
    for case in original.suffix():
        before=original.encode(model,generation,active);advance(model,case)
        result.append(dict(phase=len(result)+1,case=case,before=before,after=original.encode(model,generation,active)))
    assert original.encode(model,generation,active)==original.expected_state(image)
    return result


def expected_state(image):return history(image)[-1]['after']
