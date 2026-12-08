#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual-exec workload for native I/O over the complete canonical pin state."""
from __future__ import annotations
import guest_file_exec_scenario as initial
import vfs_fcntl_exec_scenario as setter

HIGH_ADDRESS=1<<47
PROGRAM='tests/fixtures/vfs_exec_io_program.S'
prefix=setter.prefix


def suffix():
    def row(kind,nr,a=0,b=0,c=0,d=0,result=0,payload=b''):
        return(kind,nr,a,b,c,d,result,payload)
    return[
      row('fcntl',72,1,1,result=-9),row('fcntl',72,3,1,result=-9),row('fcntl',72,5,1,result=-9),
      row('fcntl',72,2,1),row('fcntl',72,4,1),row('fcntl',72,6,1),
      row('seek',8,2,0,1,result=2),row('seek',8,4,0,1,result=3),row('seek',8,6,0,1),
      row('read',0,6,0x600800,4,result=4,payload=b'\x7fELF'),
      row('write',1,6,0x600800,1,result=-9),
      row('write',1,6,HIGH_ADDRESS,1,result=-9),
      row('write',1,6,HIGH_ADDRESS,0,result=-9),
      row('read',0,6,0,0),row('dup',32,6,result=0),
      row('read',0,0,0x600804,4,result=4,payload=b'\x02\x01\x01\x00'),row('close',3,0),
      row('read',0,6,HIGH_ADDRESS,1,result=-14),
      row('write',1,2,0x600800,2,result=2,payload=b'GO'),
      row('open',257,-100,initial.PATH,1,result=-26),row('open',257,-100,initial.PATH,512,result=-26),
      row('open',257,-100,initial.BETA,1026,result=0),
      row('write',1,0,0x600800,1,result=1,payload=b'!'),row('close',3,0),
      row('open',257,-100,initial.BETA,2,result=0),row('open',257,-100,initial.BETA,2,result=1),
      row('open',257,-100,initial.PATH,0,result=3),
      row('read',0,3,0x600800,4,result=4,payload=b'\x7fELF'),
      row('write',1,2,0x600800,4,result=4,payload=b'EXEC'),row('seek',8,2,0,1,result=8),
      row('read',0,6,0x600808,2,result=2,payload=b'\x00\x00'),row('read',0,6,0,0),row('exit',60,0),
    ]


def sequence(image):
    return prefix(image)+[('exec',59,initial.PATH,initial.ARGV,0,0,0,b'')]+suffix()


def advance(model,case):
    kind,nr,a,b,c,d,wanted,payload=case
    if nr in(0,1)and wanted>=0:
        result,user=model.operate(nr+3,a,c,user=payload if nr else bytes(c))
        assert result==wanted and(nr or user[:result]==payload),(case,result,user[:result])
    else:setter.advance(model,case)


def history(image):
    model=initial.Model();generation=1;active=0;rows=[]
    for phase,case in enumerate(sequence(image)):
        before=initial.encode(model,generation,active)
        if case[1]==59 and case[6]==0:
            initial.close_exec(model);generation+=1;active=1
        else:advance(model,case)
        after=initial.encode(model,generation,active)
        rows.append(dict(phase=phase,case=case,before=before,after=after))
    assert len(rows)==71 and sum(r['case'][1]in(0,1)for r in rows)==13
    return rows


def expected_state(image):return history(image)[-1]['after']
