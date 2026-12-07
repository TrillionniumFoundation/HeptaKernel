#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent duplicate-from-minimum history across real file-backed exec."""
from __future__ import annotations
import re
import guest_file_exec_scenario as original
from vfs_dupfd_model import Model as DupModel

HIGH=0xaabbccdd00000000


class Model(original.Model):
    dupfd=DupModel.dupfd


def row(kind,fd,command,argument=0,wanted=0):
    return(kind,72,fd,command,argument,0,wanted,b'')


def prefix(image):
    result=[]
    for case in original.prefix(image):
        kind,nr,a,b,c,d,wanted,payload=case
        if kind=='dup'and wanted==2:
            result.extend((row('dupfd',HIGH|1,HIGH,HIGH|2,2),
                row('fcntl',2,1),row('fcntl',1,1,wanted=1)))
        elif kind=='open'and wanted==3:
            result.extend((row('dupfd',1,1030,3,3),
                row('fcntl',3,1,wanted=1),row('fcntl',2,1)))
        elif kind=='dup'and wanted==6:
            result.extend((row('dupfd',5,0,6,6),row('fcntl',6,1),row('fcntl',5,1,wanted=1),
                row('dupfd',HIGH|5,HIGH|1030,HIGH|7,7),row('fcntl',7,1,wanted=1)))
        else:result.append(case)
    assert len(result)==31
    return result


def suffix():
    rows=original.suffix();rows.insert(3,row('fcntl',7,1,wanted=-9));assert len(rows)==21
    return rows


def advance(model,case):
    kind,nr,a,b,c,d,wanted,payload=case
    if kind=='dupfd':actual=model.dupfd(a,c,b&0xffffffff==1030)
    elif kind=='fcntl':
        fd=a&0xffffffff;assert b&0xffffffff==1
        actual=-9 if fd>=8 or model.fds[fd][1]is None else int(model.fds[fd][2])
    else:original.advance(model,case);return
    assert actual==wanted,(case,actual)


def history(image):
    model=Model();result=[];generation=1;active=0
    for phase,case in enumerate(prefix(image)):
        before=original.encode(model,generation,active);advance(model,case)
        result.append(dict(phase=phase,case=case,before=before,after=original.encode(model,generation,active)))
    assert [fd for fd,row in enumerate(model.fds)if row[1]is not None and row[2]]==[1,3,5,7]
    original.close_exec(model);generation=2;active=1
    for case in suffix():
        before=original.encode(model,generation,active);advance(model,case)
        result.append(dict(phase=len(result)+1,case=case,before=before,after=original.encode(model,generation,active)))
    return result


def expected_state(image):return history(image)[-1]['after']


def program_source(original_source):
    """Keep real ELF code, adding one post-exec GETFD for the new CLO alias."""
    seen=[]
    def renumber(match):
        index=int(match[1]);seen.append(index)
        return '    exec_call '+str(index+(index>=3))+','
    result=re.sub(r'^    exec_call (\d+),',renumber,original_source,flags=re.M)
    assert seen==list(range(20)),seen
    old='    exec_call 2, 72, 5, 1, 0, -9\n';assert result.count(old)==1
    return result.replace(old,old+'    exec_call 3, 72, 7, 1, 0, -9\n')
